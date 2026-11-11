//! Validacao de conteudo de um `Model` ja lido pela forma tipada.
//!
//! Dois momentos: a forma de AUTORIA pode ter `extends` (as referencias cruzadas entre fluxos,
//! transportes e fatos so sao conferidas depois da resolucao); a forma PUBLICADA e plana, completa
//! e confere tudo. Os codigos de `Issue` sao estaveis e documentados no contrato.

use std::collections::{BTreeMap, BTreeSet};

use regex::Regex;

use crate::{
    Issue, ModelError, limits,
    model::{
        Action, Capability, Detection, EffectiveLimits, Extract, Flow, Maturity, Model, Param,
        PreconditionOp, SCHEMA_ID, Step, Transport, TransportKind,
    },
    pattern,
};

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Form {
    Source,
    Published,
}

struct Check {
    issues: Vec<Issue>,
    regexes: usize,
}

impl Check {
    fn bad(&mut self, path: &str, code: &'static str) {
        if self.issues.len() < 64 {
            self.issues.push(Issue {
                // Os caminhos carregam nomes escritos pelo autor do arquivo.
                path: crate::error::printable(path, 200),
                code,
            });
        }
    }

    fn regex(&mut self, path: &str, source: &str) -> Option<Regex> {
        self.regexes += 1;
        if self.regexes > limits::MAX_REGEXES {
            if self.regexes == limits::MAX_REGEXES + 1 {
                self.bad(path, "too_many_regexes");
            }
            return None;
        }
        match pattern::compile(source) {
            Ok(regex) => Some(regex),
            Err(code) => {
                self.bad(path, code);
                None
            }
        }
    }

    fn count(&mut self, path: &str, length: usize, max: usize) {
        if length > max {
            self.bad(path, "too_many_items");
        }
    }
}

/// Nome de fluxo, captura, fato, parametro, regra: `[a-z][a-z0-9_]{0,47}`.
pub fn is_name(text: &str) -> bool {
    let mut chars = text.chars();
    text.chars().count() <= limits::MAX_NAME_CHARS
        && chars.next().is_some_and(|first| first.is_ascii_lowercase())
        && chars.all(|c| c.is_ascii_lowercase() || c.is_ascii_digit() || c == '_')
}

/// Identificador do modelo: `[a-z0-9][a-z0-9._-]{0,62}`. Nunca tem 64 caracteres, entao nao se
/// confunde com um hash SHA-256 hexadecimal.
pub fn is_model_id(text: &str) -> bool {
    let mut chars = text.chars();
    text.len() <= limits::MAX_MODEL_ID_CHARS
        && chars
            .next()
            .is_some_and(|first| first.is_ascii_lowercase() || first.is_ascii_digit())
        && chars
            .all(|c| c.is_ascii_lowercase() || c.is_ascii_digit() || matches!(c, '.' | '_' | '-'))
}

pub fn is_sha256_hex(text: &str) -> bool {
    text.len() == 64
        && text
            .bytes()
            .all(|b| b.is_ascii_digit() || (b'a'..=b'f').contains(&b))
}

/// Caracteres que disfarcam texto exibido a pessoas (controle, direcao, largura zero, tags).
pub(crate) fn is_disguised(c: char) -> bool {
    disguised(c)
}

fn disguised(c: char) -> bool {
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
                | '\u{00AD}'
                | '\u{180E}'
                | '\u{115F}'
                | '\u{3164}'
                | '\u{FFF9}'..='\u{FFFB}'
                | '\u{E0000}'..='\u{E007F}'
        )
}

/// Texto exibido: 1..=max caracteres, sem espacos nas pontas, sem caractere disfarcado.
fn is_text(text: &str, max: usize) -> bool {
    let length = text.chars().count();
    (1..=max).contains(&length) && text == text.trim() && !text.chars().any(disguised)
}

fn is_version_text(text: &str) -> bool {
    (1..=32).contains(&text.len())
        && text.bytes().all(|b| {
            b.is_ascii_alphanumeric() || matches!(b, b'.' | b'_' | b'(' | b')' | b'+' | b'-')
        })
}

/// OID numerico com pontos: 2..=64 arcos `u32` sem zero a esquerda.
pub fn is_oid(text: &str) -> bool {
    let arcs: Vec<&str> = text.split('.').collect();
    (2..=64).contains(&arcs.len())
        && arcs.iter().all(|arc| {
            !arc.is_empty()
                && arc.len() <= 10
                && arc.bytes().all(|b| b.is_ascii_digit())
                && (arc.len() == 1 || !arc.starts_with('0'))
                && arc.parse::<u32>().is_ok()
        })
}

fn is_json_pointer(text: &str) -> bool {
    if text.len() > 256 || text.chars().any(char::is_control) {
        return false;
    }
    if text.is_empty() {
        return true;
    }
    if !text.starts_with('/') {
        return false;
    }
    let bytes = text.as_bytes();
    bytes
        .iter()
        .enumerate()
        .all(|(index, b)| *b != b'~' || matches!(bytes.get(index + 1), Some(b'0' | b'1')))
}

fn is_path_prefix(text: &str) -> bool {
    text.starts_with('/')
        && text.len() <= limits::MAX_PATH_CHARS
        && !text.contains("..")
        && !text.contains("//")
        && text
            .bytes()
            .all(|b| b.is_ascii_graphic() && !matches!(b, b'?' | b'#' | b'\\' | b'%'))
}

/// Caminho de uma requisicao: prefixo permitido + consulta opcional com alfabeto restrito.
fn is_request_path(text: &str) -> bool {
    let (path, query) = match text.split_once('?') {
        Some((path, query)) => (path, Some(query)),
        None => (text, None),
    };
    is_path_prefix(path)
        && query.is_none_or(|q| {
            !q.is_empty()
                && q.len() <= 128
                && q.bytes().all(|b| {
                    b.is_ascii_alphanumeric()
                        || matches!(b, b'=' | b'&' | b'_' | b'.' | b',' | b'-')
                })
        })
}

const CREDENTIAL_PLACEHOLDERS: [&str; 3] = ["username", "password", "enable_secret"];
const SECRET_PLACEHOLDERS: [&str; 2] = ["password", "enable_secret"];

/// `{{nome}}` do texto, na ordem; `Err` para `{{` sem fechar ou com nome fora do formato.
fn placeholders(text: &str) -> Result<Vec<&str>, &'static str> {
    let mut found = Vec::new();
    let mut rest = text;
    while let Some(start) = rest.find("{{") {
        let after = &rest[start + 2..];
        let end = after.find("}}").ok_or("placeholder_unterminated")?;
        let name = &after[..end];
        if !is_name(name) {
            return Err("placeholder_invalid_name");
        }
        found.push(name);
        rest = &after[end + 2..];
    }
    Ok(found)
}

/// Texto enviado a sessao do equipamento: uma linha, imprimivel, com `{{nome}}` apenas dos nomes
/// permitidos. Quebra de linha, NUL, ESC e demais controles sao recusados.
fn check_command(check: &mut Check, path: &str, text: &str, allowed: &[&str]) -> Vec<String> {
    let length = text.chars().count();
    if length == 0 {
        check.bad(path, "command_empty");
        return Vec::new();
    }
    if length > limits::MAX_COMMAND_CHARS {
        check.bad(path, "command_too_long");
        return Vec::new();
    }
    if text.chars().any(disguised) {
        check.bad(path, "command_control_character");
        return Vec::new();
    }
    match placeholders(text) {
        Ok(names) => {
            for name in &names {
                if !allowed.contains(name) {
                    check.bad(path, "placeholder_unknown");
                }
            }
            names.into_iter().map(str::to_owned).collect()
        }
        Err(code) => {
            check.bad(path, code);
            Vec::new()
        }
    }
}

fn check_range(
    check: &mut Check,
    path: &str,
    value: Option<u32>,
    min: u32,
    max: u32,
) -> Option<u32> {
    match value {
        Some(value) if value < min || value > max => {
            check.bad(path, "out_of_range");
            None
        }
        other => other,
    }
}

pub fn validate(model: &Model, form: Form) -> Result<(), ModelError> {
    let mut check = Check {
        issues: Vec::new(),
        regexes: 0,
    };
    let flat = model.extends.is_empty();

    if model.schema != SCHEMA_ID {
        return Err(ModelError::UnsupportedSchema(model.schema.clone()));
    }
    if !is_model_id(&model.id) {
        check.bad("id", "invalid_id");
    }
    if let Some(title) = &model.title
        && !is_text(title, limits::MAX_TEXT_CHARS)
    {
        check.bad("title", "invalid_text");
    }
    check_lineage(&mut check, model, form);
    check_identity(&mut check, model);
    check_detection(&mut check, &model.detection);
    let transports = check_transports(&mut check, &model.transports);

    let eff = check_limits(&mut check, model);
    let session_ok = transports.iter().any(|kind| kind.is_session());
    if !model.session_init.is_empty() {
        check.count(
            "session_init",
            model.session_init.len(),
            limits::MAX_SESSION_INIT_STEPS,
        );
        if flat && !session_ok {
            check.bad("session_init", "no_session_transport");
        }
        let mut names = BTreeMap::new();
        check_steps(
            &mut check,
            "session_init",
            &model.session_init,
            StepScope::Init,
            &eff,
            &[],
            &mut names,
        );
    }

    let mut captures: BTreeMap<String, TransportKind> = BTreeMap::new();
    check.count("flows", model.flows.len(), limits::MAX_FLOWS);
    for (name, flow) in &model.flows {
        let path = format!("flows.{name}");
        if !is_name(name) {
            check.bad(&path, "invalid_name");
        }
        check_flow(
            &mut check,
            &path,
            flow,
            model,
            &transports,
            &eff,
            &mut captures,
        );
    }

    check_facts(&mut check, model, flat, &captures);
    check_normalization(&mut check, model);
    check_sanitization(&mut check, model);
    check_actions(&mut check, model, flat, &transports);
    check_capabilities(&mut check, model, flat);
    check_fixtures(&mut check, model);
    check_maturity(&mut check, model, flat, &transports);

    if check.issues.is_empty() {
        Ok(())
    } else {
        Err(ModelError::Invalid(check.issues))
    }
}

fn check_lineage(check: &mut Check, model: &Model, form: Form) {
    match form {
        Form::Source => {
            if model.resolved.is_some() {
                check.bad("resolved", "resolved_forbidden_in_source");
            }
            check.count("extends", model.extends.len(), limits::MAX_EXTENDS);
            let mut seen = BTreeSet::new();
            for (index, parent) in model.extends.iter().enumerate() {
                let path = format!("extends[{index}]");
                if !is_model_id(parent) {
                    check.bad(&path, "invalid_id");
                } else if *parent == model.id {
                    check.bad(&path, "extends_self");
                } else if !seen.insert(parent) {
                    check.bad(&path, "duplicate");
                }
            }
        }
        Form::Published => {
            if !model.extends.is_empty() {
                check.bad("extends", "extends_unresolved");
            }
            if let Some(resolved) = &model.resolved {
                if resolved.from.is_empty() || resolved.from.len() > limits::MAX_EXTENDS {
                    check.bad("resolved.from", "invalid_count");
                }
                if resolved.depth == 0
                    || usize::from(resolved.depth) > limits::MAX_INHERITANCE_DEPTH
                {
                    check.bad("resolved.depth", "out_of_range");
                }
                for (index, parent) in resolved.from.iter().enumerate() {
                    if !is_model_id(&parent.id) || !is_sha256_hex(&parent.sha256) {
                        check.bad(&format!("resolved.from[{index}]"), "invalid_parent");
                    }
                }
            }
        }
    }
}

fn check_identity(check: &mut Check, model: &Model) {
    let identity = &model.identity;
    for (field, value) in [
        ("vendor", &identity.vendor),
        ("platform", &identity.platform),
        ("family", &identity.family),
    ] {
        if !is_text(value, 64) {
            check.bad(&format!("identity.{field}"), "invalid_text");
        }
    }
    check.count(
        "identity.firmware",
        identity.firmware.len(),
        limits::MAX_FIRMWARE_RANGES,
    );
    for (index, range) in identity.firmware.iter().enumerate() {
        let path = format!("identity.firmware[{index}]");
        if range.min.is_none() && range.max.is_none() {
            check.bad(&path, "range_without_bounds");
        }
        for (field, value) in [("min", &range.min), ("max", &range.max)] {
            if let Some(value) = value
                && !is_version_text(value)
            {
                check.bad(&format!("{path}.{field}"), "invalid_version");
            }
        }
    }
}

fn check_detection(check: &mut Check, detection: &Detection) {
    for (field, list) in [
        ("banner", &detection.banner),
        ("prompt", &detection.prompt),
        ("sys_descr", &detection.sys_descr),
    ] {
        check.count(
            &format!("detection.{field}"),
            list.len(),
            limits::MAX_DETECTION_PER_LIST,
        );
        for (index, source) in list.iter().enumerate() {
            check.regex(&format!("detection.{field}[{index}]"), source);
        }
    }
    check.count(
        "detection.sys_object_id",
        detection.sys_object_id.len(),
        limits::MAX_DETECTION_PER_LIST,
    );
    for (index, oid) in detection.sys_object_id.iter().enumerate() {
        if !is_oid(oid) {
            check.bad(&format!("detection.sys_object_id[{index}]"), "invalid_oid");
        }
    }
}

fn check_transports(check: &mut Check, transports: &[Transport]) -> Vec<TransportKind> {
    check.count("transports", transports.len(), limits::MAX_TRANSPORTS);
    let mut kinds = Vec::new();
    for (index, transport) in transports.iter().enumerate() {
        let path = format!("transports[{index}]");
        if kinds.contains(&transport.kind) {
            check.bad(&path, "duplicate_transport");
        }
        kinds.push(transport.kind);
        if transport.port == Some(0) {
            check.bad(&format!("{path}.port"), "out_of_range");
        }
        match transport.kind {
            TransportKind::Rest => {
                if transport.allowed_path_prefixes.is_empty() {
                    check.bad(
                        &format!("{path}.allowed_path_prefixes"),
                        "required_for_rest",
                    );
                }
                check.count(
                    &format!("{path}.allowed_path_prefixes"),
                    transport.allowed_path_prefixes.len(),
                    limits::MAX_PATH_PREFIXES,
                );
                for (at, prefix) in transport.allowed_path_prefixes.iter().enumerate() {
                    if !is_path_prefix(prefix) {
                        check.bad(
                            &format!("{path}.allowed_path_prefixes[{at}]"),
                            "invalid_path",
                        );
                    }
                }
            }
            _ => {
                if !transport.allowed_path_prefixes.is_empty() {
                    check.bad(&format!("{path}.allowed_path_prefixes"), "only_for_rest");
                }
            }
        }
        if transport.kind == TransportKind::Snmp {
            if transport.snmp_versions.is_empty() {
                check.bad(&format!("{path}.snmp_versions"), "required_for_snmp");
            }
        } else if !transport.snmp_versions.is_empty() {
            check.bad(&format!("{path}.snmp_versions"), "only_for_snmp");
        }
    }
    kinds
}

fn check_limits(check: &mut Check, model: &Model) -> EffectiveLimits {
    let given = &model.limits;
    check_range(
        check,
        "limits.max_bytes",
        given.max_bytes,
        1,
        limits::CEILING_BYTES,
    );
    check_range(
        check,
        "limits.max_lines",
        given.max_lines,
        1,
        limits::CEILING_LINES,
    );
    check_range(
        check,
        "limits.max_duration_ms",
        given.max_duration_ms,
        limits::MIN_TIMEOUT_MS,
        limits::CEILING_DURATION_MS,
    );
    check_range(
        check,
        "limits.step_timeout_ms",
        given.step_timeout_ms,
        limits::MIN_TIMEOUT_MS,
        limits::CEILING_STEP_TIMEOUT_MS,
    );
    let eff = given.effective();
    if eff.step_timeout_ms > eff.max_duration_ms {
        check.bad("limits.step_timeout_ms", "exceeds_max_duration");
    }
    eff
}

#[derive(Clone, Copy, PartialEq, Eq)]
enum StepScope {
    Init,
    Flow(TransportKind),
}

fn check_flow(
    check: &mut Check,
    path: &str,
    flow: &Flow,
    model: &Model,
    transports: &[TransportKind],
    eff: &EffectiveLimits,
    captures: &mut BTreeMap<String, TransportKind>,
) {
    let flat = model.extends.is_empty();
    if flat && !transports.contains(&flow.transport) {
        check.bad(&format!("{path}.transport"), "transport_not_declared");
    }
    if flow.steps.is_empty() {
        check.bad(&format!("{path}.steps"), "empty");
    }
    check.count(
        &format!("{path}.steps"),
        flow.steps.len(),
        limits::MAX_STEPS_PER_FLOW,
    );
    let prefixes: &[String] = model
        .transports
        .iter()
        .find(|transport| transport.kind == flow.transport)
        .map_or(&[], |transport| transport.allowed_path_prefixes.as_slice());
    let mut names = BTreeMap::new();
    check_steps(
        check,
        &format!("{path}.steps"),
        &flow.steps,
        StepScope::Flow(flow.transport),
        eff,
        prefixes,
        &mut names,
    );
    let flow_name = path.trim_start_matches("flows.");
    for name in names.keys() {
        captures.insert(format!("{flow_name}.{name}"), flow.transport);
    }
}

fn check_steps(
    check: &mut Check,
    path: &str,
    steps: &[Step],
    scope: StepScope,
    eff: &EffectiveLimits,
    prefixes: &[String],
    names: &mut BTreeMap<String, ()>,
) {
    let session = match scope {
        StepScope::Init => true,
        StepScope::Flow(kind) => kind.is_session(),
    };
    let timeout_max = limits::CEILING_STEP_TIMEOUT_MS.min(eff.max_duration_ms);
    for (index, step) in steps.iter().enumerate() {
        let here = format!("{path}[{index}]");
        let mut declare = |check: &mut Check, name: &str| {
            if !is_name(name) {
                check.bad(&format!("{here}.name"), "invalid_name");
            } else if names.insert(name.to_owned(), ()).is_some() {
                check.bad(&format!("{here}.name"), "duplicate_capture");
            }
        };
        let compatible = match step {
            Step::Send { .. } | Step::Expect { .. } => session,
            Step::Capture { .. } => session && scope != StepScope::Init,
            Step::Request { .. } => scope == StepScope::Flow(TransportKind::Rest),
            Step::SnmpGet { .. } | Step::SnmpWalk { .. } => {
                scope == StepScope::Flow(TransportKind::Snmp)
            }
        };
        if !compatible {
            check.bad(&here, "step_not_allowed_for_transport");
            continue;
        }
        match step {
            Step::Send { text, secret } => {
                let found = check_command(
                    check,
                    &format!("{here}.text"),
                    text,
                    &CREDENTIAL_PLACEHOLDERS,
                );
                if !secret
                    && found
                        .iter()
                        .any(|n| SECRET_PLACEHOLDERS.contains(&n.as_str()))
                {
                    check.bad(&format!("{here}.secret"), "secret_flag_required");
                }
            }
            Step::Expect {
                pattern,
                timeout_ms,
            } => {
                check.regex(&format!("{here}.pattern"), pattern);
                check_range(
                    check,
                    &format!("{here}.timeout_ms"),
                    *timeout_ms,
                    limits::MIN_TIMEOUT_MS,
                    timeout_max,
                );
            }
            Step::Capture {
                name,
                until,
                max_bytes,
                max_lines,
                timeout_ms,
                paginate,
            } => {
                declare(check, name);
                check.regex(&format!("{here}.until"), until);
                check_range(
                    check,
                    &format!("{here}.max_bytes"),
                    *max_bytes,
                    1,
                    eff.max_bytes,
                );
                check_range(
                    check,
                    &format!("{here}.max_lines"),
                    *max_lines,
                    1,
                    eff.max_lines,
                );
                check_range(
                    check,
                    &format!("{here}.timeout_ms"),
                    *timeout_ms,
                    limits::MIN_TIMEOUT_MS,
                    timeout_max,
                );
                if let Some(paginate) = paginate {
                    check.regex(&format!("{here}.paginate.pattern"), &paginate.pattern);
                    let key_ok = (1..=8).contains(&paginate.send.chars().count())
                        && !paginate.send.chars().any(disguised);
                    if !key_ok {
                        check.bad(&format!("{here}.paginate.send"), "invalid_key");
                    }
                    if paginate.max_pages == 0 || paginate.max_pages > limits::CEILING_PAGES {
                        check.bad(&format!("{here}.paginate.max_pages"), "out_of_range");
                    }
                }
            }
            Step::Request {
                path: request_path,
                capture,
                max_bytes,
                timeout_ms,
            } => {
                declare(check, capture);
                if !is_request_path(request_path) {
                    check.bad(&format!("{here}.path"), "invalid_path");
                } else if !prefixes.is_empty()
                    && !prefixes
                        .iter()
                        .any(|prefix| request_path.starts_with(prefix.as_str()))
                {
                    check.bad(&format!("{here}.path"), "path_outside_allowed_prefixes");
                }
                check_range(
                    check,
                    &format!("{here}.max_bytes"),
                    *max_bytes,
                    1,
                    eff.max_bytes,
                );
                check_range(
                    check,
                    &format!("{here}.timeout_ms"),
                    *timeout_ms,
                    limits::MIN_TIMEOUT_MS,
                    timeout_max,
                );
            }
            Step::SnmpGet { oid, capture } => {
                declare(check, capture);
                if !is_oid(oid) {
                    check.bad(&format!("{here}.oid"), "invalid_oid");
                }
            }
            Step::SnmpWalk {
                oid,
                capture,
                max_rows,
                max_bytes,
                timeout_ms,
            } => {
                declare(check, capture);
                if !is_oid(oid) {
                    check.bad(&format!("{here}.oid"), "invalid_oid");
                }
                check_range(
                    check,
                    &format!("{here}.max_rows"),
                    *max_rows,
                    1,
                    limits::CEILING_SNMP_ROWS,
                );
                check_range(
                    check,
                    &format!("{here}.max_bytes"),
                    *max_bytes,
                    1,
                    eff.max_bytes,
                );
                check_range(
                    check,
                    &format!("{here}.timeout_ms"),
                    *timeout_ms,
                    limits::MIN_TIMEOUT_MS,
                    timeout_max,
                );
            }
        }
    }
}

fn check_facts(
    check: &mut Check,
    model: &Model,
    flat: bool,
    captures: &BTreeMap<String, TransportKind>,
) {
    check.count("facts", model.facts.len(), limits::MAX_FACTS);
    for (name, fact) in &model.facts {
        let path = format!("facts.{name}");
        if !is_name(name) {
            check.bad(&path, "invalid_name");
        }
        if let Some(description) = &fact.description
            && !is_text(description, limits::MAX_TEXT_CHARS)
        {
            check.bad(&format!("{path}.description"), "invalid_text");
        }
        let source = captures.get(&fact.from);
        if flat && source.is_none() {
            check.bad(&format!("{path}.from"), "unknown_capture");
        }
        let expected = match &fact.extract {
            Extract::Regex { pattern, group } => {
                if let Some(regex) = check.regex(&format!("{path}.extract.pattern"), pattern)
                    && usize::from(*group) >= regex.captures_len()
                {
                    check.bad(&format!("{path}.extract.group"), "unknown_group");
                }
                "session"
            }
            Extract::JsonPointer { pointer } => {
                if !is_json_pointer(pointer) {
                    check.bad(&format!("{path}.extract.pointer"), "invalid_pointer");
                }
                "rest"
            }
            Extract::Oid { oid } => {
                if !is_oid(oid) {
                    check.bad(&format!("{path}.extract.oid"), "invalid_oid");
                }
                "snmp"
            }
        };
        if let Some(kind) = source {
            let matches = match expected {
                "session" => kind.is_session(),
                "rest" => *kind == TransportKind::Rest,
                _ => *kind == TransportKind::Snmp,
            };
            if !matches {
                check.bad(&format!("{path}.extract"), "extract_does_not_fit_capture");
            }
        }
    }
}

fn check_normalization(check: &mut Check, model: &Model) {
    let list = &model.normalization.volatile_lines;
    check.count(
        "normalization.volatile_lines",
        list.len(),
        limits::MAX_VOLATILE_LINES,
    );
    for (index, source) in list.iter().enumerate() {
        check.regex(&format!("normalization.volatile_lines[{index}]"), source);
    }
}

fn check_sanitization(check: &mut Check, model: &Model) {
    check.count(
        "sanitization",
        model.sanitization.len(),
        limits::MAX_REDACTIONS,
    );
    for (name, rule) in &model.sanitization {
        let path = format!("sanitization.{name}");
        if !is_name(name) {
            check.bad(&path, "invalid_name");
        }
        if let Some(regex) = check.regex(&format!("{path}.pattern"), &rule.pattern)
            && let Err(code) = pattern::check_replacement(&rule.replacement, &regex)
        {
            check.bad(&format!("{path}.replacement"), code);
        }
    }
}

fn check_actions(check: &mut Check, model: &Model, flat: bool, transports: &[TransportKind]) {
    check.count("actions", model.actions.len(), limits::MAX_ACTIONS);
    for (name, action) in &model.actions {
        let path = format!("actions.{name}");
        if !is_name(name) {
            check.bad(&path, "invalid_name");
        }
        check_action(check, &path, action, model, flat, transports);
    }
}

fn check_action(
    check: &mut Check,
    path: &str,
    action: &Action,
    model: &Model,
    flat: bool,
    transports: &[TransportKind],
) {
    if !action.transport.is_session() {
        check.bad(
            &format!("{path}.transport"),
            "actions_need_session_transport",
        );
    } else if flat && !transports.contains(&action.transport) {
        check.bad(&format!("{path}.transport"), "transport_not_declared");
    }
    if let Some(description) = &action.description
        && !is_text(description, limits::MAX_TEXT_CHARS)
    {
        check.bad(&format!("{path}.description"), "invalid_text");
    }
    check.count(
        &format!("{path}.params"),
        action.params.len(),
        limits::MAX_PARAMS_PER_ACTION,
    );
    for (name, param) in &action.params {
        let here = format!("{path}.params.{name}");
        if !is_name(name) {
            check.bad(&here, "invalid_name");
        }
        check_param(check, &here, param);
    }
    if action.commands.is_empty() {
        check.bad(&format!("{path}.commands"), "empty");
    }
    check.count(
        &format!("{path}.commands"),
        action.commands.len(),
        limits::MAX_COMMANDS_PER_ACTION,
    );
    let declared: Vec<&str> = action.params.keys().map(String::as_str).collect();
    for (index, command) in action.commands.iter().enumerate() {
        check_command(
            check,
            &format!("{path}.commands[{index}]"),
            command,
            &declared,
        );
    }
    check.count(
        &format!("{path}.error_patterns"),
        action.error_patterns.len(),
        limits::MAX_ERROR_PATTERNS,
    );
    for (index, source) in action.error_patterns.iter().enumerate() {
        check.regex(&format!("{path}.error_patterns[{index}]"), source);
    }
    match (action.error_patterns.is_empty(), &action.prompt) {
        (true, Some(_)) => check.bad(&format!("{path}.prompt"), "prompt_needs_error_patterns"),
        (false, None) => check.bad(
            &format!("{path}.error_patterns"),
            "error_patterns_need_prompt",
        ),
        (false, Some(prompt)) => {
            check.regex(&format!("{path}.prompt"), prompt);
        }
        (true, None) => {}
    }
    check.count(
        &format!("{path}.preconditions"),
        action.preconditions.len(),
        limits::MAX_PRECONDITIONS,
    );
    for (index, precondition) in action.preconditions.iter().enumerate() {
        let here = format!("{path}.preconditions[{index}]");
        if flat && !model.facts.contains_key(&precondition.fact) {
            check.bad(&format!("{here}.fact"), "unknown_fact");
        }
        match (precondition.op, &precondition.value) {
            (PreconditionOp::Present, None) => {}
            (PreconditionOp::Present, Some(_)) => {
                check.bad(&format!("{here}.value"), "value_not_allowed")
            }
            (_, Some(value)) if is_text(value, 128) => {}
            _ => check.bad(&format!("{here}.value"), "value_required"),
        }
    }
}

/// Caracteres que um parametro de string NUNCA pode aceitar: todos os de controle (C0, DEL, C1,
/// inclusive o CSI de 8 bits U+009B), de direcao, de largura zero e de "tag". `Param::accepts`
/// os recusa sempre; aqui o modelo e recusado se o proprio padrao admite algum deles.
fn forbidden_value_chars() -> impl Iterator<Item = char> {
    const RANGES: [(u32, u32); 12] = [
        (0x00, 0x9f),
        (0xad, 0xad),
        (0x61c, 0x61c),
        (0x115f, 0x115f),
        (0x180e, 0x180e),
        (0x200b, 0x2064),
        (0x2066, 0x2069),
        (0x3164, 0x3164),
        (0xfeff, 0xfeff),
        (0xfff9, 0xfffb),
        (0xe0000, 0xe007f),
        (0x2028, 0x2029),
    ];
    RANGES
        .into_iter()
        .flat_map(|(from, to)| from..=to)
        .filter_map(char::from_u32)
        .filter(|c| disguised(*c))
}

fn check_param(check: &mut Check, path: &str, param: &Param) {
    match param {
        Param::String { pattern, max_len } => {
            if *max_len == 0 || *max_len > limits::MAX_PARAM_VALUE_CHARS {
                check.bad(&format!("{path}.max_len"), "out_of_range");
            }
            // O padrao e exigido sobre o valor INTEIRO (`\A(?:...)\z`), entao nao importa se o
            // autor ancorou. Ele compila sozinho e embrulhado.
            if check.regex(&format!("{path}.pattern"), pattern).is_some() {
                match pattern::whole(pattern) {
                    Err(code) => check.bad(&format!("{path}.pattern"), code),
                    Ok(whole) => {
                        // Sondas por classe: cada caractere proibido, so e entre letras.
                        let admits = forbidden_value_chars().any(|c| {
                            whole.is_match(&c.to_string()) || whole.is_match(&format!("x{c}x"))
                        });
                        if admits {
                            check.bad(
                                &format!("{path}.pattern"),
                                "pattern_accepts_control_characters",
                            );
                        }
                    }
                }
            }
        }
        Param::Integer { min, max } => {
            let range = i64::from(i32::MIN)..=i64::from(i32::MAX);
            if min > max || !range.contains(min) || !range.contains(max) {
                check.bad(path, "invalid_integer_range");
            }
        }
        Param::Enum { values } => {
            if values.is_empty() || values.len() > limits::MAX_ENUM_VALUES {
                check.bad(&format!("{path}.values"), "invalid_count");
            }
            let mut seen = BTreeSet::new();
            for (index, value) in values.iter().enumerate() {
                if !is_text(value, 64) || value.contains("{{") {
                    check.bad(&format!("{path}.values[{index}]"), "invalid_text");
                } else if !seen.insert(value) {
                    check.bad(&format!("{path}.values[{index}]"), "duplicate");
                }
            }
        }
        Param::Boolean {} => {}
    }
}

fn check_capabilities(check: &mut Check, model: &Model, flat: bool) {
    check.count(
        "capabilities",
        model.capabilities.len(),
        Capability::ALL.len(),
    );
    let mut declared = BTreeSet::new();
    for (index, capability) in model.capabilities.iter().enumerate() {
        if !declared.insert(*capability) {
            check.bad(&format!("capabilities[{index}]"), "duplicate");
        }
    }
    if flat {
        for (name, flow) in &model.flows {
            if !declared.contains(&flow.capability) {
                check.bad(
                    &format!("flows.{name}.capability"),
                    "capability_not_declared",
                );
            }
        }
    }
}

fn check_fixtures(check: &mut Check, model: &Model) {
    check.count("fixtures", model.fixtures.len(), limits::MAX_FIXTURES);
    let mut ids = BTreeSet::new();
    for (index, fixture) in model.fixtures.iter().enumerate() {
        let path = format!("fixtures[{index}]");
        if !is_name(&fixture.id) {
            check.bad(&format!("{path}.id"), "invalid_name");
        } else if !ids.insert(&fixture.id) {
            check.bad(&format!("{path}.id"), "duplicate");
        }
        if !is_sha256_hex(&fixture.sha256) {
            check.bad(&format!("{path}.sha256"), "invalid_sha256");
        }
    }
}

fn check_maturity(check: &mut Check, model: &Model, flat: bool, transports: &[TransportKind]) {
    check.count(
        "maturity",
        model.maturity.len(),
        limits::MAX_MATURITY_ENTRIES,
    );
    for (entry, state) in &model.maturity {
        let path = format!("maturity.{entry}");
        if matches!(
            state,
            Maturity::ValidatedSimulator | Maturity::ValidatedDevice
        ) {
            // DEC-016/017: compatibilidade so com evidencia, e a evidencia vive no registro.
            check.bad(&path, "validated_requires_registry_evidence");
        }
        let (transport, capability) = match entry.split_once('/') {
            Some((transport, capability)) => (transport, Some(capability)),
            None => (entry.as_str(), None),
        };
        let Some(kind) = TransportKind::parse(transport) else {
            check.bad(&path, "invalid_entry");
            continue;
        };
        if flat && !transports.contains(&kind) {
            check.bad(&path, "transport_not_declared");
        }
        if let Some(capability) = capability {
            match Capability::parse(capability) {
                None => check.bad(&path, "invalid_entry"),
                Some(wanted) => {
                    let backed = model
                        .flows
                        .values()
                        .any(|flow| flow.transport == kind && flow.capability == wanted)
                        || model.actions.values().any(|action| {
                            action.transport == kind && wanted == Capability::ConfigRestore
                        });
                    if flat && !backed {
                        check.bad(&path, "no_flow_for_entry");
                    }
                }
            }
        }
    }
}
