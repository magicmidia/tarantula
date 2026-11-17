//! Logs do AGENT enviados ao SERVER (04-T11, DEC-025/030/082, P-46). O lote viaja no quadro
//! `LogBatch` (melhor esforco: nao ha recibo nem repeticao duravel) como `TARANTULA_AGENT_LOG_V1\n`
//! + JSON, no molde de `TARANTULA_AGENT_FACTS_V1`.
//!
//! Este modulo e a UNICA fonte do vocabulario e dos tetos: o AGENT o aplica ANTES de gravar no anel e
//! de enviar; o SERVER o aplica DE NOVO ao receber (nunca confia no remoto). O log e **estruturado**:
//! `code` vem de um catalogo fechado (`CODES`), as chaves de `fields` de outro (`KEYS`) e cada valor
//! e um escalar curto de classe conhecida. Nada de linha bruta, de texto de erro, de saida de
//! equipamento, de caminho ou de endereco: o que nao cabe no vocabulario e descartado e contado.
//!
//! A varredura de segredo e de MELHOR ESFORCO e e a ultima das camadas (AGENTS.md: nenhuma
//! sanitizacao detecta um segredo desconhecido): o que protege e o vocabulario fechado e a classe do
//! valor (minusculas, algarismos e `_`, sem espaco, `=`, `:` ou `@`), de modo que uma senha digitada
//! numa mensagem nunca chega a ser um valor valido.

use std::collections::BTreeMap;

use serde::{Deserialize, Serialize};

/// Prefixo do payload do lote.
pub const MAGIC: &[u8] = b"TARANTULA_AGENT_LOG_V1\n";
/// Menor versao menor do protocolo em que o quadro existe (a mesma dos jobs, 03-T13).
pub const MIN_PROTOCOL_MINOR: u32 = 4;
/// Tetos do lote (DEC-082: abaixo de 64 KiB) e da entrada.
pub const MAX_BATCH_BYTES: usize = 48 * 1024;
pub const MAX_ENTRIES: usize = 200;
pub const MAX_ENTRY_BYTES: usize = 512;
pub const MAX_FIELDS: usize = 8;
pub const MAX_VALUE_CHARS: usize = 64;
/// Taxa por vinculo de organizacao que o SERVER faz cumprir: um lote por 10 s e 600 entradas por minuto.
pub const MIN_BATCH_INTERVAL_SECONDS: u64 = 10;
pub const MAX_ENTRIES_PER_MINUTE: usize = 600;
/// Intervalo entre lotes do AGENT: com 200 entradas por lote, 21 s dao no maximo 571 entradas por
/// minuto, abaixo do orcamento do SERVER com folga para a latencia da rede (um lote a cada 10 s
/// passaria dos 600/min e o excesso seria recusado depois de o AGENT ja ter apagado o anel).
pub const SHIP_INTERVAL_SECONDS: u64 = 21;
const _: () = assert!(
    SHIP_INTERVAL_SECONDS > MIN_BATCH_INTERVAL_SECONDS
        && MAX_ENTRIES as u64 * 60 <= MAX_ENTRIES_PER_MINUTE as u64 * SHIP_INTERVAL_SECONDS
);
/// Anel local do AGENT.
pub const RING_MAX_ENTRIES: usize = 10_000;
pub const RING_MAX_BYTES: usize = 8 * 1024 * 1024;
/// O que o codigo vira quando nao esta no catalogo (sem `fields`).
pub const UNKNOWN: &str = "unknown";

pub const LEVELS: [&str; 3] = ["error", "warn", "info"];
pub const COMPONENTS: [&str; 8] = [
    "session",
    "collector",
    "scheduler",
    "vault",
    "storage",
    "time",
    "package",
    "change",
];

/// De quem e um codigo. `Organization`: o evento diz respeito a UMA organizacao e so e valido com
/// `organization_id` (sem ela e DESCARTADO e contado, nunca entregue: o anel de um AGENT compartilhado
/// recebe a entrada "do AGENT" em todas as organizacoes). `Agent`: evento do processo (partida, tempo,
/// disco), entregue a cada organizacao vinculada e sem identificador de nenhuma.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum Scope {
    Agent,
    Organization,
}

/// O catalogo de codigos (o contrato do AGENT: um codigo novo entra aqui junto com o modulo que o
/// emite; um teste do AGENT confere que todo evento de log do codigo-fonte esta aqui). O nome do
/// evento do `Logger` e o codigo.
pub const CODES: &[(&str, &str, Scope)] = &[
    ("agent_started", "session", Scope::Agent),
    ("agent_failed", "session", Scope::Agent),
    ("all_organization_tasks_stopped", "session", Scope::Agent),
    ("config_invalid", "session", Scope::Agent),
    ("config_valid", "session", Scope::Agent),
    ("enroll_complete", "session", Scope::Agent),
    ("enroll_failed", "session", Scope::Agent),
    ("init_complete", "session", Scope::Agent),
    ("init_failed", "session", Scope::Agent),
    (
        "organization_service_stopped",
        "session",
        Scope::Organization,
    ),
    ("organization_task_panicked", "session", Scope::Agent),
    ("renewal_candidate_failed", "session", Scope::Agent),
    ("renewal_certificate_received", "session", Scope::Agent),
    ("renewal_certificate_refused", "session", Scope::Agent),
    ("renewal_denied", "session", Scope::Agent),
    ("renewal_discard_failed", "session", Scope::Agent),
    ("renewal_discarded", "session", Scope::Agent),
    ("renewal_request_failed", "session", Scope::Agent),
    ("renewal_state_unreadable", "session", Scope::Agent),
    ("runtime_unavailable", "session", Scope::Agent),
    ("shutdown_complete", "session", Scope::Agent),
    ("shutdown_grace_exceeded", "session", Scope::Agent),
    ("shutdown_started", "session", Scope::Agent),
    ("signal_handlers_unavailable", "session", Scope::Agent),
    ("stop_signal_received", "session", Scope::Agent),
    ("sync_completed", "session", Scope::Organization),
    ("sync_restored", "session", Scope::Organization),
    ("sync_service_stopped", "session", Scope::Agent),
    ("sync_unavailable", "session", Scope::Organization),
    ("discovery_batch_rejected", "collector", Scope::Organization),
    ("discovery_finished", "collector", Scope::Organization),
    ("discovery_refused", "collector", Scope::Organization),
    ("discovery_started", "collector", Scope::Organization),
    ("job_collected", "collector", Scope::Organization),
    ("job_failed_before_start", "collector", Scope::Organization),
    ("job_not_started", "collector", Scope::Organization),
    ("job_refused", "collector", Scope::Organization),
    ("job_reported", "collector", Scope::Organization),
    ("job_stopped", "collector", Scope::Organization),
    ("port_check_refused", "collector", Scope::Organization),
    ("terminal_closed", "collector", Scope::Organization),
    ("terminal_opened", "collector", Scope::Organization),
    ("terminal_refused", "collector", Scope::Organization),
    ("rest_invalid_config", "collector", Scope::Organization),
    ("rest_request", "collector", Scope::Organization),
    ("rest_request_failed", "collector", Scope::Organization),
    ("telnet_cleartext_session", "collector", Scope::Organization),
    (
        "telnet_protocol_violation",
        "collector",
        Scope::Organization,
    ),
    (
        "occurrence_refused_result_kept",
        "scheduler",
        Scope::Organization,
    ),
    ("schedule_materialized", "scheduler", Scope::Organization),
    (
        "schedule_occurrence_not_started",
        "scheduler",
        Scope::Organization,
    ),
    (
        "schedule_occurrence_waits",
        "scheduler",
        Scope::Organization,
    ),
    ("schedule_tick_failed", "scheduler", Scope::Organization),
    (
        "storage_diagnostic_deferred",
        "storage",
        Scope::Organization,
    ),
    (
        "storage_diagnostic_recorded",
        "storage",
        Scope::Organization,
    ),
    ("storage_paused", "storage", Scope::Agent),
    ("storage_purge_failed", "storage", Scope::Organization),
    ("storage_purged", "storage", Scope::Organization),
    ("storage_reserve_released", "storage", Scope::Agent),
    ("storage_resumed", "storage", Scope::Agent),
    ("time_anchor_persist_failed", "time", Scope::Agent),
    ("time_anchor_regression", "time", Scope::Agent),
    ("time_anchor_reset", "time", Scope::Agent),
    ("time_reset_complete", "time", Scope::Agent),
    ("time_sample_rejected", "time", Scope::Agent),
    ("time_trusted", "time", Scope::Agent),
    ("change_deferral_dropped", "change", Scope::Organization),
    (
        "change_deferral_not_persisted",
        "change",
        Scope::Organization,
    ),
    ("change_deferrals_not_loaded", "change", Scope::Organization),
    ("change_deferred", "change", Scope::Organization),
    ("change_executed", "change", Scope::Organization),
    ("change_not_started", "change", Scope::Organization),
    ("change_lease_too_short", "change", Scope::Organization),
    ("change_refusal_not_recorded", "change", Scope::Organization),
    ("change_refused", "change", Scope::Organization),
    ("change_report_declined", "change", Scope::Organization),
    ("change_reported", "change", Scope::Organization),
    ("changes_closed_in_doubt", "change", Scope::Organization),
    ("operations_resumed", "package", Scope::Organization),
    ("operations_suspended", "package", Scope::Organization),
    ("package_installed", "package", Scope::Organization),
    ("package_rejected", "package", Scope::Organization),
    ("package_sections_dropped", "package", Scope::Organization),
    ("package_withheld", "package", Scope::Organization),
];

/// Classe do valor de uma chave.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum Kind {
    /// `[a-z0-9][a-z0-9_]*`: enumeracao curta ou numero em decimal.
    Token,
    /// `[0-9a-f-]{8,64}`: identificador (hexadecimal ou uuid) de coisa de UMA organizacao.
    Id,
}

/// O vocabulario de chaves de `fields`: `(chave, classe, de-organizacao)`. Uma chave "de organizacao"
/// identifica algo de uma organizacao (job, ocorrencia, ativo) e so e valida numa entrada que tem
/// `organization_id`: a entrada do AGENT (sem organizacao) e entregue a TODAS as organizacoes
/// vinculadas e por construcao nao leva identificador de nenhuma.
pub const KEYS: &[(&str, Kind, bool)] = &[
    ("job", Kind::Id, true),
    ("occurrence", Kind::Id, true),
    ("scope", Kind::Id, true),
    ("probed", Kind::Token, false),
    ("alive", Kind::Token, false),
    ("asset_id", Kind::Id, true),
    ("code", Kind::Token, false),
    ("outcome", Kind::Token, false),
    ("reason", Kind::Token, false),
    ("cause", Kind::Token, false),
    ("signal", Kind::Token, false),
    ("risk", Kind::Token, false),
    ("retry", Kind::Token, false),
    ("organizations", Kind::Token, false),
    ("attempted", Kind::Token, false),
    ("confirmed", Kind::Token, false),
    ("unsendable", Kind::Token, false),
    ("remaining", Kind::Token, false),
    ("pending", Kind::Token, false),
    ("schedules", Kind::Token, false),
    ("schedules_received", Kind::Token, false),
    ("schedules_rewound", Kind::Token, false),
    ("host_keys", Kind::Token, false),
    ("revision", Kind::Token, false),
    ("rejected", Kind::Token, false),
    ("purged", Kind::Token, false),
    ("skipped_invalid", Kind::Token, false),
    ("occurrences", Kind::Token, false),
    ("absorbed", Kind::Token, false),
    ("failures", Kind::Token, false),
    ("grace_seconds", Kind::Token, false),
    ("restart_in_seconds", Kind::Token, false),
    ("available_bytes", Kind::Token, false),
    ("total_bytes", Kind::Token, false),
    ("pause_below_bytes", Kind::Token, false),
    ("old_generation", Kind::Token, false),
    ("bytes", Kind::Token, false),
    // 05-T8 (terminal): the session (16 random bytes in hexadecimal), the mode and transport (`read`, `ssh`), the
    // duration and the counts of bytes. Never keys, output, credential, banner or command.
    ("session", Kind::Id, true),
    ("mode", Kind::Token, false),
    ("transport", Kind::Token, false),
    ("seconds", Kind::Token, false),
    ("bytes_in", Kind::Token, false),
    ("bytes_out", Kind::Token, false),
    ("errors", Kind::Token, false),
];

/// Palavras que nenhum valor de log pode conter (ultima camada, melhor esforco).
const SECRET_WORDS: [&str; 7] = [
    "password",
    "passwd",
    "passphrase",
    "secret",
    "community",
    "private_key",
    "begin_",
];

pub fn component_of(code: &str) -> Option<&'static str> {
    CODES
        .iter()
        .find(|(known, _, _)| *known == code)
        .map(|(_, component, _)| *component)
}

pub fn scope_of(code: &str) -> Option<Scope> {
    CODES
        .iter()
        .find(|(known, _, _)| *known == code)
        .map(|(_, _, scope)| *scope)
}

pub fn key_of(name: &str) -> Option<(Kind, bool)> {
    KEYS.iter()
        .find(|(key, _, _)| *key == name)
        .map(|(_, kind, scoped)| (*kind, *scoped))
}

/// Se `value` e um valor de log aceitavel para uma chave da classe `kind`.
pub fn value_is_clean(kind: Kind, value: &str) -> bool {
    if value.is_empty() || value.chars().count() > MAX_VALUE_CHARS {
        return false;
    }
    let shaped = match kind {
        Kind::Token => {
            value.as_bytes()[0].is_ascii_alphanumeric()
                && value
                    .bytes()
                    .all(|b| b.is_ascii_lowercase() || b.is_ascii_digit() || b == b'_')
        }
        Kind::Id => {
            (8..=MAX_VALUE_CHARS).contains(&value.len())
                && value
                    .bytes()
                    .all(|b| b.is_ascii_digit() || (b'a'..=b'f').contains(&b) || b == b'-')
        }
    };
    shaped && !SECRET_WORDS.iter().any(|word| value.contains(word))
}

/// Saneia um conjunto de campos candidatos: fica so o que esta no vocabulario, com valor limpo, e uma
/// chave "de organizacao" so quando a entrada tem organizacao (`with_organization`). Devolve os campos
/// e quantos candidatos foram descartados (contagem para o diagnostico, nunca o conteudo).
pub fn sanitize_fields<'a>(
    candidates: impl IntoIterator<Item = (&'a str, &'a str)>,
    with_organization: bool,
) -> (BTreeMap<String, String>, u32) {
    let mut kept = BTreeMap::new();
    let mut discarded = 0_u32;
    for (key, value) in candidates {
        let accepted = key_of(key).is_some_and(|(kind, scoped)| {
            (with_organization || !scoped)
                && value_is_clean(kind, value)
                && !kept.contains_key(key)
                && kept.len() < MAX_FIELDS
        });
        if accepted {
            kept.insert(key.to_owned(), value.to_owned());
        } else {
            discarded = discarded.saturating_add(1);
        }
    }
    (kept, discarded)
}

#[derive(Clone, Debug, Eq, PartialEq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Entry {
    pub ts_unix: i64,
    pub level: String,
    pub component: String,
    pub code: String,
    pub organization_id: Option<String>,
    pub fields: BTreeMap<String, String>,
}

#[derive(Clone, Debug, Eq, PartialEq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Batch {
    pub v: u32,
    /// 16 bytes aleatorios em hexadecimal minusculo: a chave de idempotencia do SERVER.
    pub batch_id: String,
    /// Entradas que o AGENT descartou desde o ultimo lote (anel cheio, taxa, valor invalido).
    pub dropped: u64,
    pub entries: Vec<Entry>,
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum BatchError {
    TooLarge,
    BadMagic,
    Malformed,
    BadVersion,
    BadBatchId,
    TooManyEntries,
    EntryTooLarge,
    BadLevel,
    BadComponent,
    BadCode,
    ForeignOrganization,
    /// Codigo de escopo de organizacao sem `organization_id`.
    MissingOrganization,
}

impl BatchError {
    /// Codigo estavel (contador e diagnostico), nunca texto do lote.
    pub fn code(self) -> &'static str {
        match self {
            Self::TooLarge => "too_large",
            Self::BadMagic => "bad_magic",
            Self::Malformed => "malformed",
            Self::BadVersion => "bad_version",
            Self::BadBatchId => "bad_batch_id",
            Self::TooManyEntries => "too_many_entries",
            Self::EntryTooLarge => "entry_too_large",
            Self::BadLevel => "bad_level",
            Self::BadComponent => "bad_component",
            Self::BadCode => "bad_code",
            Self::ForeignOrganization => "foreign_organization",
            Self::MissingOrganization => "missing_organization",
        }
    }
}

fn lower_hex(value: &str, length: usize) -> bool {
    value.len() == length
        && value
            .bytes()
            .all(|b| b.is_ascii_digit() || (b'a'..=b'f').contains(&b))
}

impl Batch {
    pub fn encode(&self) -> Result<Vec<u8>, BatchError> {
        let json = serde_json::to_vec(self).map_err(|_| BatchError::Malformed)?;
        let mut payload = Vec::with_capacity(MAGIC.len() + json.len());
        payload.extend_from_slice(MAGIC);
        payload.extend_from_slice(&json);
        if payload.len() > MAX_BATCH_BYTES {
            return Err(BatchError::TooLarge);
        }
        Ok(payload)
    }

    /// Le o payload SEM confiar nele: tamanho, prefixo, JSON estrito (campo desconhecido recusa),
    /// versao, identificador, quantidade e, por entrada, forma, tamanho e organizacao. O que e so
    /// vocabulario (codigo fora do catalogo, chave ou valor fora da classe) nao recusa o lote: a
    /// entrada e REESCRITA (`UNKNOWN` sem campos; campos fora do vocabulario descartados) e o numero de
    /// reescritas vai junto, para o contador. `organization_id` e a organizacao do vinculo a que o
    /// quadro se destina: uma entrada de outra organizacao recusa o lote inteiro.
    pub fn decode(payload: &[u8], organization_id: &str) -> Result<(Self, u32), BatchError> {
        if payload.len() > MAX_BATCH_BYTES {
            return Err(BatchError::TooLarge);
        }
        let json = payload.strip_prefix(MAGIC).ok_or(BatchError::BadMagic)?;
        let mut batch: Self = serde_json::from_slice(json).map_err(|_| BatchError::Malformed)?;
        if batch.v != 1 {
            return Err(BatchError::BadVersion);
        }
        if !lower_hex(&batch.batch_id, 32) || batch.batch_id.bytes().all(|b| b == b'0') {
            return Err(BatchError::BadBatchId);
        }
        if batch.entries.len() > MAX_ENTRIES {
            return Err(BatchError::TooManyEntries);
        }
        let mut rewritten = 0_u32;
        for entry in &mut batch.entries {
            if !LEVELS.contains(&entry.level.as_str()) {
                return Err(BatchError::BadLevel);
            }
            if !COMPONENTS.contains(&entry.component.as_str()) {
                return Err(BatchError::BadComponent);
            }
            let shaped = (1..=48).contains(&entry.code.len())
                && entry.code.as_bytes()[0].is_ascii_lowercase()
                && entry
                    .code
                    .bytes()
                    .all(|b| b.is_ascii_lowercase() || b.is_ascii_digit() || b == b'_');
            if !shaped {
                return Err(BatchError::BadCode);
            }
            if let Some(owner) = &entry.organization_id
                && owner != organization_id
            {
                return Err(BatchError::ForeignOrganization);
            }
            if entry.organization_id.is_none() && scope_of(&entry.code) == Some(Scope::Organization)
            {
                return Err(BatchError::MissingOrganization);
            }
            match component_of(&entry.code) {
                Some(component) => entry.component = component.to_owned(),
                None => {
                    entry.code = UNKNOWN.to_owned();
                    if !entry.fields.is_empty() {
                        rewritten = rewritten.saturating_add(1);
                    }
                    entry.fields.clear();
                }
            }
            let with_organization = entry.organization_id.is_some();
            let (fields, discarded) = sanitize_fields(
                entry
                    .fields
                    .iter()
                    .map(|(key, value)| (key.as_str(), value.as_str())),
                with_organization,
            );
            if discarded > 0 {
                rewritten = rewritten.saturating_add(1);
            }
            entry.fields = fields;
            let size = serde_json::to_vec(&*entry).map_err(|_| BatchError::Malformed)?;
            if size.len() > MAX_ENTRY_BYTES {
                return Err(BatchError::EntryTooLarge);
            }
        }
        Ok((batch, rewritten))
    }
}

/// Estado de armazenamento do volume do AGENT (FIM-B, REQ-019, DEC-025/138), no campo `storage` do `LogBatch`. O
/// SERVER nao confia no remoto: so o vocabulario fechado e o teto abaixo entram no banco.
pub const STORAGE_LEVELS: [&str; 3] = ["ok", "low", "full"];
/// Teto de `free_mib` (1 PiB): acima disso o valor nao e de um volume real e o estado e recusado, nao truncado.
pub const MAX_STORAGE_FREE_MIB: u64 = 1 << 30;

/// `Err` com o codigo estavel do primeiro campo recusado.
pub fn check_storage(level: &str, free_mib: u64) -> Result<(), &'static str> {
    if !STORAGE_LEVELS.contains(&level) {
        return Err("storage_level");
    }
    if free_mib > MAX_STORAGE_FREE_MIB {
        return Err("storage_free_mib");
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn a_storage_state_is_a_closed_level_and_a_bounded_free_space() {
        for level in STORAGE_LEVELS {
            assert_eq!(check_storage(level, 0), Ok(()));
        }
        assert_eq!(check_storage("ok", MAX_STORAGE_FREE_MIB), Ok(()));
        assert_eq!(check_storage("OK", 1), Err("storage_level"));
        assert_eq!(check_storage("", 1), Err("storage_level"));
        assert_eq!(check_storage("critical", 1), Err("storage_level"));
        assert_eq!(
            check_storage("low", MAX_STORAGE_FREE_MIB + 1),
            Err("storage_free_mib")
        );
        assert_eq!(check_storage("full", u64::MAX), Err("storage_free_mib"));
    }

    const ORG: &str = "0123456789abcdef0123456789abcdef";

    fn entry(code: &str, organization: Option<&str>, fields: &[(&str, &str)]) -> Entry {
        Entry {
            ts_unix: 1_700_000_000,
            level: "warn".into(),
            component: component_of(code).unwrap_or("session").into(),
            code: code.into(),
            organization_id: organization.map(str::to_owned),
            fields: fields
                .iter()
                .map(|(k, v)| ((*k).to_owned(), (*v).to_owned()))
                .collect(),
        }
    }

    fn batch(entries: Vec<Entry>) -> Batch {
        Batch {
            v: 1,
            batch_id: "00000000000000000000000000000001".into(),
            dropped: 0,
            entries,
        }
    }

    #[test]
    fn every_code_has_a_known_component_and_the_vocabulary_is_unique() {
        let mut seen = std::collections::BTreeSet::new();
        for (code, component, _) in CODES {
            assert!(COMPONENTS.contains(component), "{code}");
            assert!(seen.insert(*code), "duplicate {code}");
            assert!(
                value_is_clean(Kind::Token, code) || code.contains('_'),
                "{code}"
            );
        }
        let mut keys = std::collections::BTreeSet::new();
        for (key, _, _) in KEYS {
            assert!(keys.insert(*key), "duplicate {key}");
        }
    }

    #[test]
    fn a_well_formed_batch_round_trips() {
        let original = batch(vec![entry(
            "job_collected",
            Some(ORG),
            &[
                ("job", "0123abcd-0123-0123-0123-0123456789ab"),
                ("outcome", "completed"),
            ],
        )]);
        let payload = original.encode().expect("encodes");
        let (decoded, rewritten) = Batch::decode(&payload, ORG).expect("decodes");
        assert_eq!(decoded, original);
        assert_eq!(rewritten, 0);
    }

    #[test]
    fn values_outside_their_class_are_dropped_and_a_planted_secret_never_survives() {
        // Texto livre, chave desconhecida, valor com `=`/`:`/espaco, classe errada e palavra de segredo.
        let (fields, discarded) = sanitize_fields(
            [
                ("reason", "password hunter2"),
                ("reason", "enable secret 9 abc"),
                ("code", "ok"),
                ("path", "/api/v1/x"),
                ("cause", "user:hunter2"),
                ("signal", "Hunter2"),
                ("risk", "secret_hunter2"),
                ("job", "not-hex-zz"),
                ("bytes", "10"),
            ],
            true,
        );
        assert_eq!(
            fields
                .iter()
                .map(|(k, v)| (k.as_str(), v.as_str()))
                .collect::<Vec<_>>(),
            vec![("bytes", "10"), ("code", "ok")]
        );
        assert_eq!(discarded, 7);
        // Controle positivo: valores limpos passam.
        assert!(value_is_clean(Kind::Token, "completed"));
        assert!(value_is_clean(Kind::Id, "0123456789abcdef0123456789abcdef"));
    }

    #[test]
    fn an_identifier_of_an_organization_is_never_carried_by_an_entry_without_one() {
        let (fields, discarded) =
            sanitize_fields([("job", "0123abcd-0123"), ("outcome", "completed")], false);
        assert_eq!(fields.len(), 1);
        assert!(fields.contains_key("outcome"));
        assert_eq!(discarded, 1);
        let (with, _) = sanitize_fields([("job", "0123abcd-0123")], true);
        assert!(with.contains_key("job"));
    }

    #[test]
    fn the_server_rewrites_an_unknown_code_without_fields() {
        let sent = batch(vec![entry(
            "brand_new_thing",
            None,
            &[("outcome", "completed")],
        )]);
        let payload = sent.encode().expect("encodes");
        let (decoded, rewritten) = Batch::decode(&payload, ORG).expect("decodes");
        assert_eq!(decoded.entries[0].code, UNKNOWN);
        assert!(decoded.entries[0].fields.is_empty());
        assert_eq!(rewritten, 1);
        // Controle positivo: o codigo do catalogo segue com os campos.
        let known = batch(vec![entry(
            "time_trusted",
            None,
            &[("outcome", "completed")],
        )]);
        let (decoded, _) = Batch::decode(&known.encode().expect("encodes"), ORG).expect("decodes");
        assert_eq!(decoded.entries[0].fields.len(), 1);
    }

    #[test]
    fn an_entry_of_an_organization_code_without_organization_refuses_the_batch() {
        // The code is of one organization: with no organization it would be told to all of them.
        let without = batch(vec![entry("telnet_cleartext_session", None, &[])]);
        assert_eq!(
            Batch::decode(&without.encode().expect("encodes"), ORG).unwrap_err(),
            BatchError::MissingOrganization
        );
        // Controle positivo: the same code with the organization, and an AGENT-level code without one.
        let with = batch(vec![
            entry("telnet_cleartext_session", Some(ORG), &[]),
            entry("time_trusted", None, &[]),
        ]);
        assert!(Batch::decode(&with.encode().expect("encodes"), ORG).is_ok());
        assert_eq!(scope_of("job_collected"), Some(Scope::Organization));
        assert_eq!(scope_of("time_trusted"), Some(Scope::Agent));
        assert_eq!(scope_of("brand_new_thing"), None);
    }

    #[test]
    fn a_hostile_batch_is_refused_as_a_whole() {
        let good = batch(vec![entry("job_collected", Some(ORG), &[])]);
        assert!(Batch::decode(&good.encode().expect("encodes"), ORG).is_ok());
        // Organizacao que o vinculo nao serve.
        let other = batch(vec![entry(
            "job_collected",
            Some("ffffffffffffffffffffffffffffffff"),
            &[],
        )]);
        assert_eq!(
            Batch::decode(&other.encode().expect("encodes"), ORG).unwrap_err(),
            BatchError::ForeignOrganization
        );
        // Mais de 200 entradas.
        let many = batch(
            (0..=MAX_ENTRIES)
                .map(|_| entry("shutdown_started", None, &[]))
                .collect(),
        );
        assert_eq!(
            Batch::decode(&many.encode().expect("encodes"), ORG).unwrap_err(),
            BatchError::TooManyEntries
        );
        // Prefixo, versao, identificador, nivel, componente e JSON estrito.
        assert_eq!(Batch::decode(b"{}", ORG).unwrap_err(), BatchError::BadMagic);
        let mut wrong = batch(vec![]);
        wrong.v = 2;
        assert_eq!(
            Batch::decode(&wrong.encode().expect("encodes"), ORG).unwrap_err(),
            BatchError::BadVersion
        );
        let mut zero = batch(vec![]);
        zero.batch_id = "0".repeat(32);
        assert_eq!(
            Batch::decode(&zero.encode().expect("encodes"), ORG).unwrap_err(),
            BatchError::BadBatchId
        );
        let mut level = entry("job_collected", None, &[]);
        level.level = "debug".into();
        assert_eq!(
            Batch::decode(&batch(vec![level]).encode().expect("encodes"), ORG).unwrap_err(),
            BatchError::BadLevel
        );
        let mut component = entry("job_collected", None, &[]);
        component.component = "terminal".into();
        assert_eq!(
            Batch::decode(&batch(vec![component]).encode().expect("encodes"), ORG).unwrap_err(),
            BatchError::BadComponent
        );
        let mut raw = MAGIC.to_vec();
        raw.extend_from_slice(br#"{"v":1,"batch_id":"00000000000000000000000000000001","dropped":0,"entries":[],"extra":1}"#);
        assert_eq!(Batch::decode(&raw, ORG).unwrap_err(), BatchError::Malformed);
        assert_eq!(
            Batch::decode(&vec![b'x'; MAX_BATCH_BYTES + 1], ORG).unwrap_err(),
            BatchError::TooLarge
        );
    }

    #[test]
    fn an_entry_above_the_ceiling_refuses_the_batch_and_a_full_batch_of_ordinary_ones_fits() {
        // Oito campos de 64 caracteres passam de 512 B: o AGENT corta campos ate caber, o SERVER recusa.
        let mut big = entry("job_collected", Some(ORG), &[]);
        for key in [
            "code", "outcome", "reason", "cause", "signal", "risk", "retry", "bytes",
        ] {
            big.fields.insert(key.into(), "a".repeat(MAX_VALUE_CHARS));
        }
        let size = serde_json::to_vec(&big).expect("serializes").len();
        assert!(size > MAX_ENTRY_BYTES, "{size}");
        let payload = batch(vec![big]).encode().expect("encodes");
        assert_eq!(
            Batch::decode(&payload, ORG).unwrap_err(),
            BatchError::EntryTooLarge
        );
        // Controle positivo: 200 entradas comuns cabem nos dois tetos (200 entradas e 48 KiB).
        let ordinary = entry(
            "job_collected",
            Some(ORG),
            &[
                ("outcome", "completed"),
                ("job", "0123abcd-0123-0123-0123-0123456789ab"),
            ],
        );
        let full = batch((0..MAX_ENTRIES).map(|_| ordinary.clone()).collect());
        let payload = full.encode().expect("200 ordinary entries fit");
        assert!(payload.len() <= MAX_BATCH_BYTES);
        assert_eq!(
            Batch::decode(&payload, ORG)
                .expect("decodes")
                .0
                .entries
                .len(),
            MAX_ENTRIES
        );
    }
}
