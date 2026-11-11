//! Documento de politica `tarantula.policy/v1` (OND-04, 04-T2; DEC-019/129 P-40, P-47).
//!
//! A politica DESCREVE o que avaliar; nao transporta comando. A correcao e uma referencia, por nome,
//! a uma acao publicada do modelo (`remediation.action`) com parametros literais: o comando e
//! renderizado do modelo, nunca vem daqui. Sem linguagem de programacao: so os tipos de regra
//! abaixo, expressoes regulares de tempo linear (`tarantula_device_model::pattern::compile`, o mesmo
//! codigo e os mesmos tetos do AGENT: fonte unica de "regex abusiva") e tetos fixos.
//!
//! Leitura estrita: chave desconhecida, chave repetida, numero nao inteiro, esquema de outra versao
//! e qualquer teto estourado recusam o documento INTEIRO (`parse`). A forma canonica (chaves em
//! ordem, so inteiros, campos vazios omitidos) e o que o SERVER guarda e de onde sai o SHA-256.
//! O codigo do erro e estavel e nunca repete texto do documento.

use std::collections::BTreeMap;

use serde::{Deserialize, Serialize};
use serde_json::Value;
use tarantula_device_model::{
    ModelError, canonical_bytes, is_model_id, is_name, parse_value, pattern, printable, sha256,
};

pub const SCHEMA_ID: &str = "tarantula.policy/v1";
/// Bytes do documento (tambem o teto do banco).
pub const MAX_DOCUMENT_BYTES: usize = 256 * 1024;
pub const MAX_DEPTH: usize = 8;
pub const MAX_RULES: usize = 200;
/// Expressoes regulares compiladas por revisao (todas as regras somadas).
pub const MAX_REGEXES: usize = 128;
pub const MAX_NAME_CHARS: usize = 80;
pub const MAX_DESCRIPTION_CHARS: usize = 500;
pub const MAX_TITLE_CHARS: usize = 120;
pub const MAX_TAGS: usize = 20;
pub const MAX_SITES: usize = 50;
pub const MAX_MODELS: usize = 20;
pub const MAX_LINES: usize = 50;
pub const MAX_WHEN: usize = 10;
pub const MAX_IN_VALUES: usize = 20;
pub const MAX_PARAMS: usize = 16;
pub const MAX_TEXT_CHARS: usize = 512;
pub const MAX_VALUE_CHARS: usize = 256;
pub const MAX_COUNT: u32 = 100_000;
pub const MIN_FREQUENCY_SECONDS: u32 = 300;
pub const MAX_FREQUENCY_SECONDS: u32 = 604_800;
/// Provisorio: 30 dias (o AGENT guarda ate 30 dias offline, DEC-014).
pub const MIN_DATA_AGE_SECONDS: u32 = 60;
pub const MAX_DATA_AGE_SECONDS: u32 = 2_592_000;

/// Defeito do documento: `code` estavel (nunca texto do documento) e, quando e de uma regra, a
/// posicao dela na lista.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct PolicyError {
    pub code: &'static str,
    pub rule: Option<usize>,
}

fn bad<T>(code: &'static str) -> Result<T, PolicyError> {
    Err(PolicyError { code, rule: None })
}

#[derive(Clone, Copy, Debug, Deserialize, Eq, PartialEq, Serialize)]
#[serde(rename_all = "snake_case")]
pub enum Mode {
    Alert,
    FixWithApproval,
    FixAutomatically,
}

impl Mode {
    pub fn as_str(self) -> &'static str {
        match self {
            Self::Alert => "alert",
            Self::FixWithApproval => "fix_with_approval",
            Self::FixAutomatically => "fix_automatically",
        }
    }
}

#[derive(Clone, Copy, Debug, Deserialize, Eq, PartialEq, Serialize)]
#[serde(rename_all = "snake_case")]
pub enum Severity {
    Critical,
    Medium,
    Low,
}

#[derive(Clone, Debug, Deserialize, Eq, PartialEq, Serialize)]
#[serde(deny_unknown_fields)]
pub struct Policy {
    pub schema: String,
    pub name: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub description: Option<String>,
    pub scope: Scope,
    pub mode: Mode,
    pub frequency_seconds: u32,
    pub default_severity: Severity,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub max_data_age_seconds: Option<u32>,
    pub rules: Vec<Rule>,
}

/// `{all:true}` ou listas combinadas por E entre listas e OU dentro de cada uma. O escopo vazio e
/// recusado: nunca e "tudo" por omissao.
#[derive(Clone, Debug, Default, Deserialize, Eq, PartialEq, Serialize)]
#[serde(deny_unknown_fields)]
pub struct Scope {
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub all: Option<bool>,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub tags_any: Vec<String>,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub sites: Vec<String>,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub models: Vec<String>,
}

#[derive(Clone, Copy, Debug, Deserialize, Eq, PartialEq, Serialize)]
#[serde(rename_all = "snake_case")]
pub enum Kind {
    LinesPresent,
    LinesAbsent,
    BlockPresent,
    BlockAbsent,
    Count,
    Fact,
}

#[derive(Clone, Copy, Debug, Deserialize, Eq, PartialEq, Serialize)]
#[serde(rename_all = "snake_case")]
pub enum Match {
    Exact,
    Regex,
}

#[derive(Clone, Debug, Deserialize, Eq, PartialEq, Serialize)]
#[serde(deny_unknown_fields)]
pub struct Line {
    pub text: String,
    #[serde(rename = "match")]
    pub matching: Match,
}

#[derive(Clone, Copy, Debug, Deserialize, Eq, PartialEq, Serialize)]
#[serde(rename_all = "snake_case")]
pub enum ExtentBy {
    Indent,
    Delimiter,
}

#[derive(Clone, Debug, Deserialize, Eq, PartialEq, Serialize)]
#[serde(deny_unknown_fields)]
pub struct Extent {
    pub by: ExtentBy,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub close: Option<String>,
}

/// Quantos dos blocos que casam com `open` (`block_present`) precisam satisfazer `contains`/`forbids`:
/// `all` (o padrao, quando omitido) todos; `any` pelo menos um.
#[derive(Clone, Copy, Debug, Deserialize, Eq, PartialEq, Serialize)]
#[serde(rename_all = "snake_case")]
pub enum Quantifier {
    Any,
    All,
}

#[derive(Clone, Copy, Debug, Deserialize, Eq, PartialEq, Serialize)]
#[serde(rename_all = "snake_case")]
pub enum Op {
    Equals,
    NotEquals,
    Present,
    Absent,
    In,
    Matches,
    Gte,
    Lte,
}

/// Condicao sobre um fato do ativo: a mesma forma na regra `fact` e em `when`.
#[derive(Clone, Debug, Deserialize, Eq, PartialEq, Serialize)]
#[serde(deny_unknown_fields)]
pub struct Condition {
    pub fact: String,
    pub op: Op,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub value: Option<Value>,
}

#[derive(Clone, Debug, Deserialize, Eq, PartialEq, Serialize)]
#[serde(deny_unknown_fields)]
pub struct Remediation {
    pub action: String,
    #[serde(default, skip_serializing_if = "BTreeMap::is_empty")]
    pub params: BTreeMap<String, String>,
}

/// Uma struct plana (e nao um enum etiquetado): `deny_unknown_fields` nao funciona com `flatten`, e
/// a combinacao de campos por tipo e conferida em `validate_rule`.
#[derive(Clone, Debug, Deserialize, Eq, PartialEq, Serialize)]
#[serde(deny_unknown_fields)]
pub struct Rule {
    pub id: String,
    pub title: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub severity: Option<Severity>,
    pub kind: Kind,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub lines: Option<Vec<Line>>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub open: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub extent: Option<Extent>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub quantifier: Option<Quantifier>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub contains: Option<Vec<Line>>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub forbids: Option<Vec<Line>>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub pattern: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub min: Option<u32>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub max: Option<u32>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub fact: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub op: Option<Op>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub value: Option<Value>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub when: Option<Vec<Condition>>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub remediation: Option<Remediation>,
    /// Opt-in POR REGRA da correcao automatica (P-47). So declara intencao.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub auto: Option<bool>,
}

/// O que `parse` devolve: o documento tipado e a forma que o SERVER guarda.
#[derive(Clone, Debug)]
pub struct Parsed {
    pub policy: Policy,
    pub canonical: Vec<u8>,
    pub sha256: [u8; 32],
}

fn classify(error: ModelError) -> PolicyError {
    let code = match error {
        ModelError::TooLarge => "document_too_large",
        ModelError::TooDeep => "document_too_deep",
        ModelError::TooManyNodes => "document_too_many_fields",
        ModelError::DuplicateKey => "duplicate_key",
        ModelError::FloatNotAllowed => "float_not_allowed",
        _ => "malformed",
    };
    PolicyError { code, rule: None }
}

/// A forma tipada de uma mensagem do serde, sem repetir o texto (que traria o que o autor digitou).
fn shape_code(error: &serde_json::Error) -> &'static str {
    let message = error.to_string();
    if message.starts_with("unknown field") {
        "unknown_field"
    } else if message.starts_with("missing field") {
        "missing_field"
    } else if message.starts_with("unknown variant") {
        "invalid_value"
    } else if message.starts_with("invalid type") || message.starts_with("invalid value") {
        "invalid_type"
    } else {
        "malformed"
    }
}

fn depth(value: &Value) -> usize {
    match value {
        Value::Array(items) => 1 + items.iter().map(depth).max().unwrap_or(0),
        Value::Object(map) => 1 + map.values().map(depth).max().unwrap_or(0),
        _ => 0,
    }
}

/// Bytes -> documento validado, forma canonica e hash. O esquema e conferido ANTES de qualquer
/// outra leitura: um documento de outra versao e recusado como tal, nao como "chave desconhecida".
pub fn parse(bytes: &[u8]) -> Result<Parsed, PolicyError> {
    let value = parse_value(bytes).map_err(classify)?;
    match value.get("schema").and_then(Value::as_str) {
        Some(SCHEMA_ID) => {}
        _ => return bad("unsupported_schema"),
    }
    if depth(&value) > MAX_DEPTH {
        return bad("document_too_deep");
    }
    let policy: Policy = serde_json::from_value(value).map_err(|error| PolicyError {
        code: shape_code(&error),
        rule: None,
    })?;
    validate(&policy)?;
    let canonical = canonical_of(&policy)?;
    let sha256 = sha256(&canonical);
    Ok(Parsed {
        policy,
        canonical,
        sha256,
    })
}

/// A forma canonica de um documento ja validado (o SERVER a recalcula ao duplicar).
pub fn canonical_of(policy: &Policy) -> Result<Vec<u8>, PolicyError> {
    let value = serde_json::to_value(policy).map_err(|_| PolicyError {
        code: "malformed",
        rule: None,
    })?;
    let canonical = canonical_bytes(&value).map_err(classify)?;
    if canonical.len() > MAX_DOCUMENT_BYTES {
        return bad("document_too_large");
    }
    Ok(canonical)
}

/// Texto exibido a pessoas: 1..=max caracteres, sem espacos nas pontas e sem caractere de controle,
/// de direcao ou invisivel (`printable` o escaparia, entao so e igual ao original quando limpo).
pub fn plain(text: &str, max: usize) -> bool {
    (1..=max).contains(&text.chars().count())
        && text == text.trim()
        && printable(text, usize::MAX) == text
}

fn token(text: &str) -> bool {
    (1..=64).contains(&text.len())
        && text
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'_' | b'-'))
}

/// `[a-z][a-z0-9_]{0,31}`.
pub fn is_rule_id(text: &str) -> bool {
    let mut chars = text.chars();
    text.len() <= 32
        && chars.next().is_some_and(|first| first.is_ascii_lowercase())
        && chars.all(|c| c.is_ascii_lowercase() || c.is_ascii_digit() || c == '_')
}

/// Conta e compila cada expressao regular: o teto por revisao e a regra de tamanho/complexidade sao
/// os do AGENT.
struct Regexes(usize);

impl Regexes {
    fn compile(&mut self, source: &str) -> Result<(), &'static str> {
        self.0 += 1;
        if self.0 > MAX_REGEXES {
            return Err("too_many_regexes");
        }
        pattern::compile(source).map(|_| ())
    }
}

fn distinct(items: &[String]) -> bool {
    let mut sorted: Vec<&String> = items.iter().collect();
    sorted.sort();
    sorted.windows(2).all(|pair| pair[0] != pair[1])
}

/// Confere todo o documento. O primeiro defeito vence; defeito de regra leva a posicao da regra.
pub fn validate(policy: &Policy) -> Result<(), PolicyError> {
    if policy.schema != SCHEMA_ID {
        return bad("unsupported_schema");
    }
    if !plain(&policy.name, MAX_NAME_CHARS) {
        return bad("invalid_name");
    }
    if policy
        .description
        .as_deref()
        .is_some_and(|text| !plain(text, MAX_DESCRIPTION_CHARS))
    {
        return bad("invalid_description");
    }
    validate_scope(&policy.scope)?;
    if !(MIN_FREQUENCY_SECONDS..=MAX_FREQUENCY_SECONDS).contains(&policy.frequency_seconds) {
        return bad("frequency_out_of_range");
    }
    if policy
        .max_data_age_seconds
        .is_some_and(|age| !(MIN_DATA_AGE_SECONDS..=MAX_DATA_AGE_SECONDS).contains(&age))
    {
        return bad("max_data_age_out_of_range");
    }
    if !(1..=MAX_RULES).contains(&policy.rules.len()) {
        return bad("rule_count_out_of_range");
    }
    let mut regexes = Regexes(0);
    let mut ids: Vec<&String> = Vec::with_capacity(policy.rules.len());
    for (index, rule) in policy.rules.iter().enumerate() {
        validate_rule(rule, &mut regexes).map_err(|code| PolicyError {
            code,
            rule: Some(index),
        })?;
        ids.push(&rule.id);
    }
    ids.sort();
    if let Some(index) = ids.windows(2).position(|pair| pair[0] == pair[1]) {
        // O id repetido e achado pela ordenacao: aponta a primeira regra que o tem.
        let repeated = ids[index];
        let at = policy.rules.iter().position(|rule| &rule.id == repeated);
        return Err(PolicyError {
            code: "duplicate_rule_id",
            rule: at,
        });
    }
    Ok(())
}

fn validate_scope(scope: &Scope) -> Result<(), PolicyError> {
    let lists = !(scope.tags_any.is_empty() && scope.sites.is_empty() && scope.models.is_empty());
    match (scope.all, lists) {
        (Some(true), false) => return Ok(()),
        // `all:true` com listas e ambiguo; `all:false` e escopo vazio: nunca "tudo" por omissao.
        (Some(_), _) => return bad("scope_ambiguous"),
        (None, false) => return bad("scope_empty"),
        (None, true) => {}
    }
    if scope.tags_any.len() > MAX_TAGS
        || scope.sites.len() > MAX_SITES
        || scope.models.len() > MAX_MODELS
    {
        return bad("scope_too_large");
    }
    if scope.tags_any.iter().any(|tag| !plain(tag, 64))
        || scope.sites.iter().any(|site| !token(site))
        || scope.models.iter().any(|model| !is_model_id(model))
    {
        return bad("scope_invalid_entry");
    }
    if !(distinct(&scope.tags_any) && distinct(&scope.sites) && distinct(&scope.models)) {
        return bad("scope_duplicate_entry");
    }
    Ok(())
}

fn validate_line(line: &Line, regexes: &mut Regexes) -> Result<(), &'static str> {
    match line.matching {
        Match::Exact => {
            if line.text.len() > MAX_TEXT_CHARS * 4 || !plain(&line.text, MAX_TEXT_CHARS) {
                return Err("invalid_line_text");
            }
            Ok(())
        }
        Match::Regex => regexes.compile(&line.text),
    }
}

fn validate_lines(
    lines: &[Line],
    regexes: &mut Regexes,
    required: bool,
) -> Result<(), &'static str> {
    if (required && lines.is_empty()) || lines.len() > MAX_LINES {
        return Err("line_count_out_of_range");
    }
    lines
        .iter()
        .try_for_each(|line| validate_line(line, regexes))
}

fn scalar(value: &Value) -> bool {
    match value {
        Value::Bool(_) => true,
        Value::Number(number) => number.is_i64(),
        Value::String(text) => {
            text.chars().count() <= MAX_VALUE_CHARS && printable(text, usize::MAX) == *text
        }
        _ => false,
    }
}

fn validate_condition(
    fact: &str,
    op: Op,
    value: Option<&Value>,
    regexes: &mut Regexes,
) -> Result<(), &'static str> {
    if !is_name(fact) {
        return Err("invalid_fact_name");
    }
    match (op, value) {
        (Op::Present | Op::Absent, None) => Ok(()),
        (Op::Present | Op::Absent, Some(_)) => Err("value_not_allowed"),
        (_, None) => Err("value_required"),
        (Op::Equals | Op::NotEquals, Some(value)) => {
            scalar(value).then_some(()).ok_or("invalid_fact_value")
        }
        (Op::In, Some(Value::Array(items))) => ((1..=MAX_IN_VALUES).contains(&items.len())
            && items.iter().all(scalar))
        .then_some(())
        .ok_or("invalid_fact_value"),
        (Op::Matches, Some(Value::String(source))) => regexes.compile(source),
        (Op::Gte | Op::Lte, Some(Value::Number(number))) if number.is_i64() => Ok(()),
        _ => Err("invalid_fact_value"),
    }
}

fn validate_rule(rule: &Rule, regexes: &mut Regexes) -> Result<(), &'static str> {
    if !is_rule_id(&rule.id) {
        return Err("invalid_rule_id");
    }
    if !plain(&rule.title, MAX_TITLE_CHARS) {
        return Err("invalid_title");
    }
    // Campos por tipo: o que o tipo pede e o que ele aceita; o resto e recusado.
    let has = (
        rule.lines.is_some(),
        rule.open.is_some()
            || rule.extent.is_some()
            || rule.quantifier.is_some()
            || rule.contains.is_some()
            || rule.forbids.is_some(),
        rule.pattern.is_some() || rule.min.is_some() || rule.max.is_some(),
        rule.fact.is_some() || rule.op.is_some() || rule.value.is_some(),
    );
    let wanted = match rule.kind {
        Kind::LinesPresent | Kind::LinesAbsent => (true, false, false, false),
        Kind::BlockPresent | Kind::BlockAbsent => (false, true, false, false),
        Kind::Count => (false, false, true, false),
        Kind::Fact => (false, false, false, true),
    };
    if has != wanted {
        return Err("fields_do_not_match_kind");
    }
    match rule.kind {
        Kind::LinesPresent | Kind::LinesAbsent => {
            validate_lines(rule.lines.as_deref().unwrap_or_default(), regexes, true)?;
        }
        Kind::BlockPresent | Kind::BlockAbsent => {
            let (Some(open), Some(extent)) = (&rule.open, &rule.extent) else {
                return Err("block_needs_open_and_extent");
            };
            regexes.compile(open)?;
            match (extent.by, &extent.close) {
                (ExtentBy::Indent, None) => {}
                (ExtentBy::Delimiter, Some(close)) => regexes.compile(close)?,
                _ => return Err("invalid_extent"),
            }
            let inner = rule.contains.is_some() || rule.forbids.is_some();
            // `block_absent` diz so que o bloco nao existe: sem linhas de dentro (evita ambiguidade).
            if rule.kind == Kind::BlockAbsent && (inner || rule.quantifier.is_some()) {
                return Err("fields_do_not_match_kind");
            }
            validate_lines(rule.contains.as_deref().unwrap_or_default(), regexes, false)?;
            validate_lines(rule.forbids.as_deref().unwrap_or_default(), regexes, false)?;
        }
        Kind::Count => {
            regexes.compile(rule.pattern.as_deref().ok_or("count_needs_pattern")?)?;
            if rule.min.is_none() && rule.max.is_none() {
                return Err("count_needs_a_limit");
            }
            let (min, max) = (rule.min, rule.max);
            if [min, max].iter().flatten().any(|limit| *limit > MAX_COUNT) {
                return Err("count_limit_out_of_range");
            }
            if matches!((min, max), (Some(min), Some(max)) if min > max) {
                return Err("count_min_above_max");
            }
        }
        Kind::Fact => {
            let (Some(fact), Some(op)) = (&rule.fact, rule.op) else {
                return Err("fact_needs_fact_and_op");
            };
            validate_condition(fact, op, rule.value.as_ref(), regexes)?;
        }
    }
    if let Some(when) = &rule.when {
        if !(1..=MAX_WHEN).contains(&when.len()) {
            return Err("when_count_out_of_range");
        }
        for condition in when {
            validate_condition(
                &condition.fact,
                condition.op,
                condition.value.as_ref(),
                regexes,
            )?;
        }
    }
    match (&rule.remediation, rule.auto) {
        (None, Some(true)) => return Err("auto_without_remediation"),
        (Some(remediation), _) => {
            if !is_name(&remediation.action) {
                return Err("invalid_action_name");
            }
            if remediation.params.len() > MAX_PARAMS {
                return Err("too_many_params");
            }
            for (name, value) in &remediation.params {
                if !is_name(name) {
                    return Err("invalid_param_name");
                }
                if !plain(value, MAX_VALUE_CHARS) {
                    return Err("invalid_param_value");
                }
            }
        }
        _ => {}
    }
    Ok(())
}

impl Policy {
    /// Os valores LITERAIS que a politica compara com o equipamento ou lhe envia (texto exato das
    /// linhas, valores de fato, parametros de correcao), com a regra de onde vieram, para a varredura de
    /// segredos do SERVER. Fonte de expressao regular nao e valor (ver `regex_sources`), e nome, titulo e
    /// descricao sao rotulos: ficam de fora (limite documentado; a varredura e melhor esforco).
    pub fn literals(&self) -> Vec<(Option<usize>, &str)> {
        let mut out: Vec<(Option<usize>, &str)> = Vec::new();
        for (index, rule) in self.rules.iter().enumerate() {
            let at = Some(index);
            for line in [&rule.lines, &rule.contains, &rule.forbids]
                .into_iter()
                .flatten()
                .flatten()
                .filter(|line| line.matching == Match::Exact)
            {
                out.push((at, line.text.as_str()));
            }
            let facts = rule
                .value
                .iter()
                .filter(|_| rule.op != Some(Op::Matches))
                .chain(
                    rule.when
                        .iter()
                        .flatten()
                        .filter(|condition| condition.op != Op::Matches)
                        .filter_map(|condition| condition.value.as_ref()),
                );
            for value in facts {
                match value {
                    Value::String(text) => out.push((at, text.as_str())),
                    Value::Array(items) => out.extend(
                        items
                            .iter()
                            .filter_map(Value::as_str)
                            .map(|text| (at, text)),
                    ),
                    _ => {}
                }
            }
            if let Some(remediation) = &rule.remediation {
                out.extend(remediation.params.values().map(|text| (at, text.as_str())));
            }
        }
        out
    }

    /// As FONTES de expressao regular (`match: regex`, `open`, `close`, `pattern`, `matches`), com a
    /// regra de onde vieram: um segredo digitado dentro de um padrao tambem vaza (o SERVER varre so as
    /// palavras sem metacaractere, ver `policies::scan_secrets`).
    pub fn regex_sources(&self) -> Vec<(Option<usize>, &str)> {
        let mut out: Vec<(Option<usize>, &str)> = Vec::new();
        for (index, rule) in self.rules.iter().enumerate() {
            let at = Some(index);
            for line in [&rule.lines, &rule.contains, &rule.forbids]
                .into_iter()
                .flatten()
                .flatten()
                .filter(|line| line.matching == Match::Regex)
            {
                out.push((at, line.text.as_str()));
            }
            let blocks = [rule.open.as_deref(), rule.pattern.as_deref()]
                .into_iter()
                .flatten()
                .chain(rule.extent.iter().filter_map(|e| e.close.as_deref()));
            out.extend(blocks.map(|source| (at, source)));
            let matched = rule
                .value
                .iter()
                .filter(|_| rule.op == Some(Op::Matches))
                .chain(
                    rule.when
                        .iter()
                        .flatten()
                        .filter(|condition| condition.op == Op::Matches)
                        .filter_map(|condition| condition.value.as_ref()),
                );
            out.extend(matched.filter_map(Value::as_str).map(|source| (at, source)));
        }
        out
    }
}

#[cfg(test)]
mod tests {
    use serde_json::json;
    use tarantula_device_model::limits::MAX_PATTERN_BYTES as MAX_PATTERN;

    use super::*;

    fn base() -> Value {
        json!({
            "schema": "tarantula.policy/v1",
            "name": "Base",
            "scope": {"tags_any": ["core"]},
            "mode": "alert",
            "frequency_seconds": 3600,
            "default_severity": "medium",
            "rules": [{
                "id": "ntp", "title": "NTP configurado", "kind": "lines_present",
                "lines": [{"text": "ntp server 192.0.2.1", "match": "exact"}]
            }]
        })
    }

    fn parsed(value: &Value) -> Result<Parsed, PolicyError> {
        parse(value.to_string().as_bytes())
    }

    fn code(value: &Value) -> &'static str {
        parsed(value).expect_err("must be refused").code
    }

    fn with_rule(rule: Value) -> Value {
        let mut value = base();
        value["rules"] = json!([rule]);
        value
    }

    #[test]
    fn a_valid_document_has_one_canonical_form_and_hash() {
        let first = parsed(&base()).expect("valid");
        // Mesmo conteudo, chaves em outra ordem, espacos: mesmos bytes e mesmo hash.
        let reordered = r#"{ "rules": [{"kind":"lines_present","title":"NTP configurado","id":"ntp",
            "lines":[{"match":"exact","text":"ntp server 192.0.2.1"}]}],
            "default_severity":"medium","frequency_seconds":3600,"mode":"alert",
            "scope":{"tags_any":["core"]},"name":"Base","schema":"tarantula.policy/v1" }"#;
        let second = parse(reordered.as_bytes()).expect("valid");
        assert_eq!(first.canonical, second.canonical);
        assert_eq!(first.sha256, second.sha256);
        assert!(!first.canonical.contains(&b'\n'));
        // O que o SERVER guarda e lido de volta pelo mesmo parser, com o mesmo hash.
        assert_eq!(
            parse(&first.canonical).expect("reparse").sha256,
            first.sha256
        );
    }

    #[test]
    fn the_schema_is_checked_before_anything_else() {
        let mut value = base();
        value["schema"] = json!("tarantula.policy/v2");
        value["campo_novo"] = json!(1);
        assert_eq!(code(&value), "unsupported_schema");
        value.as_object_mut().unwrap().remove("schema");
        assert_eq!(code(&value), "unsupported_schema");
    }

    #[test]
    fn unknown_keys_repeated_keys_and_floats_refuse_the_whole_document() {
        let mut value = base();
        value["extra"] = json!(true);
        assert_eq!(code(&value), "unknown_field");
        let mut value = base();
        value["rules"][0]["extra"] = json!(true);
        assert_eq!(code(&value), "unknown_field");
        let mut value = base();
        value["frequency_seconds"] = json!(3600.5);
        assert_eq!(code(&value), "float_not_allowed");
        let repeated = r#"{"schema":"tarantula.policy/v1","schema":"tarantula.policy/v1"}"#;
        assert_eq!(
            parse(repeated.as_bytes()).unwrap_err().code,
            "duplicate_key"
        );
        assert_eq!(parse(b"[").unwrap_err().code, "malformed");
    }

    #[test]
    fn the_scope_is_never_everything_by_omission() {
        let mut value = base();
        value["scope"] = json!({});
        assert_eq!(code(&value), "scope_empty");
        value["scope"] = json!({"all": false});
        assert_eq!(code(&value), "scope_ambiguous");
        value["scope"] = json!({"all": true, "sites": ["s1"]});
        assert_eq!(code(&value), "scope_ambiguous");
        value["scope"] = json!({"tags_any": []});
        assert_eq!(code(&value), "scope_empty");
        value["scope"] = json!({"all": true});
        assert!(parsed(&value).is_ok(), "controle positivo");
        value["scope"] = json!({"tags_any": ["a", "a"]});
        assert_eq!(code(&value), "scope_duplicate_entry");
        let tags: Vec<String> = (0..=MAX_TAGS).map(|n| format!("t{n}")).collect();
        value["scope"] = json!({"tags_any": tags});
        assert_eq!(code(&value), "scope_too_large");
        value["scope"] = json!({"models": ["Bad Model"]});
        assert_eq!(code(&value), "scope_invalid_entry");
        value["scope"] = json!({"sites": ["s-1"], "models": ["cisco-ios"], "tags_any": ["x"]});
        assert!(parsed(&value).is_ok());
    }

    #[test]
    fn an_abusive_regex_refuses_the_whole_document() {
        // Fonte acima do teto de bytes (513), lookaround, retrovisor e casamento vazio.
        let long = "a".repeat(MAX_PATTERN + 1);
        for (source, expected) in [
            (long.as_str(), "pattern_too_long"),
            ("(?=a)b", "pattern_invalid"),
            (r"(a)\1", "pattern_invalid"),
            ("a*", "pattern_matches_empty"),
            ("", "pattern_empty"),
        ] {
            let value = with_rule(json!({
                "id": "r", "title": "t", "kind": "count", "pattern": source, "min": 1
            }));
            let error = parsed(&value).expect_err(source);
            assert_eq!(error.code, expected, "{source}");
            assert_eq!(error.rule, Some(0));
        }
        // `(a+)+$` e inofensiva no `regex` (automatos, sem retrocesso): aceita. Controle positivo.
        let value = with_rule(json!({
            "id": "r", "title": "t", "kind": "count", "pattern": "(a+)+$", "min": 1
        }));
        assert!(parsed(&value).is_ok());
        // Um padrao de 512 bytes ainda cabe.
        let value = with_rule(json!({
            "id": "r", "title": "t", "kind": "count", "pattern": "a".repeat(MAX_PATTERN), "min": 1
        }));
        assert!(parsed(&value).is_ok());
    }

    #[test]
    fn the_regex_budget_of_a_revision_is_counted_across_rules() {
        let rule = |n: usize| {
            json!({"id": format!("r{n}"), "title": "t", "kind": "count",
                   "pattern": format!("x{n}"), "min": 1})
        };
        let mut value = base();
        value["rules"] = Value::Array((0..MAX_REGEXES).map(rule).collect());
        assert!(parsed(&value).is_ok(), "exactly the ceiling");
        value["rules"] = Value::Array((0..=MAX_REGEXES).map(rule).collect());
        let error = parsed(&value).unwrap_err();
        assert_eq!(error.code, "too_many_regexes");
        assert_eq!(error.rule, Some(MAX_REGEXES));
    }

    #[test]
    fn limits_on_the_document_and_the_rule_list() {
        let mut value = base();
        value["rules"] = json!([]);
        assert_eq!(code(&value), "rule_count_out_of_range");
        let rules: Vec<Value> = (0..=MAX_RULES)
            .map(|n| json!({"id": format!("r{n}"), "title": "t", "kind": "fact", "fact": "f", "op": "present"}))
            .collect();
        value["rules"] = Value::Array(rules);
        assert_eq!(code(&value), "rule_count_out_of_range");
        let big = "x".repeat(MAX_DOCUMENT_BYTES);
        let mut value = base();
        value["description"] = json!(big);
        assert_eq!(code(&value), "document_too_large");
        // Ids repetidos: o segundo uso e achado.
        let mut value = base();
        let rule = value["rules"][0].clone();
        value["rules"] = json!([rule.clone(), rule]);
        let error = parsed(&value).unwrap_err();
        assert_eq!((error.code, error.rule), ("duplicate_rule_id", Some(0)));
        for bad_id in ["Ntp", "1ntp", "n-tp", "", &"a".repeat(33)] {
            let mut value = base();
            value["rules"][0]["id"] = json!(bad_id);
            assert_eq!(code(&value), "invalid_rule_id", "{bad_id}");
        }
        for frequency in [299, 604_801] {
            let mut value = base();
            value["frequency_seconds"] = json!(frequency);
            assert_eq!(code(&value), "frequency_out_of_range");
        }
        for frequency in [300, 604_800] {
            let mut value = base();
            value["frequency_seconds"] = json!(frequency);
            assert!(parsed(&value).is_ok(), "{frequency}");
        }
    }

    #[test]
    fn rule_fields_must_match_the_kind() {
        let cases = [
            // linhas num tipo de bloco, bloco num tipo de linhas, nada de um tipo, campo de outro.
            json!({"id":"a","title":"t","kind":"lines_present","lines":[{"text":"x","match":"exact"}],"pattern":"y"}),
            json!({"id":"a","title":"t","kind":"lines_present"}),
            json!({"id":"a","title":"t","kind":"count","lines":[{"text":"x","match":"exact"}]}),
            json!({"id":"a","title":"t","kind":"block_absent","open":"^a","extent":{"by":"indent"},"contains":[{"text":"x","match":"exact"}]}),
            json!({"id":"a","title":"t","kind":"fact","fact":"f","op":"present","lines":[{"text":"x","match":"exact"}]}),
        ];
        for rule in cases {
            assert_eq!(
                code(&with_rule(rule.clone())),
                "fields_do_not_match_kind",
                "{rule}"
            );
        }
        let ok = json!({"id":"a","title":"t","kind":"block_present","open":"^interface","extent":{"by":"delimiter","close":"^!$"},"contains":[{"text":"no shutdown","match":"exact"}],"forbids":[{"text":"shutdown","match":"exact"}]});
        assert!(parsed(&with_rule(ok)).is_ok());
        let bad_extent = json!({"id":"a","title":"t","kind":"block_present","open":"^a","extent":{"by":"delimiter"}});
        assert_eq!(code(&with_rule(bad_extent)), "invalid_extent");
        let bad_extent = json!({"id":"a","title":"t","kind":"block_present","open":"^a","extent":{"by":"indent","close":"x"}});
        assert_eq!(code(&with_rule(bad_extent)), "invalid_extent");
    }

    #[test]
    fn the_block_quantifier_is_optional_and_only_for_block_present() {
        let block = |kind: &str, quantifier: Option<&str>| {
            let mut rule = json!({"id":"a","title":"t","kind":kind,"open":"^line vty","extent":{"by":"indent"}});
            if let Some(quantifier) = quantifier {
                rule["quantifier"] = json!(quantifier);
            }
            with_rule(rule)
        };
        // Omitido = `all`: a forma canonica nao ganha campo (as revisoes ja guardadas nao mudam de hash).
        let omitted = parsed(&block("block_present", None)).expect("valid");
        assert!(!String::from_utf8_lossy(&omitted.canonical).contains("quantifier"));
        assert!(parsed(&block("block_present", Some("all"))).is_ok());
        let any = parsed(&block("block_present", Some("any"))).expect("valid");
        assert_eq!(
            any.policy.rules[0].quantifier,
            Some(Quantifier::Any),
            "and it is read back from the canonical form"
        );
        assert_eq!(
            parse(&any.canonical).expect("reparse").policy.rules[0].quantifier,
            Some(Quantifier::Any)
        );
        // Fora de `block_present` e vocabulario fechado: recusado.
        assert_eq!(
            code(&block("block_absent", Some("all"))),
            "fields_do_not_match_kind"
        );
        assert_eq!(code(&block("block_present", Some("some"))), "invalid_value");
        let count = with_rule(
            json!({"id":"a","title":"t","kind":"count","pattern":"x","min":1,"quantifier":"all"}),
        );
        assert_eq!(code(&count), "fields_do_not_match_kind");
    }

    #[test]
    fn count_and_fact_rules_check_their_values() {
        let count = |extra: Value| {
            let mut rule = json!({"id":"a","title":"t","kind":"count","pattern":"x"});
            rule.as_object_mut()
                .unwrap()
                .extend(extra.as_object().unwrap().clone());
            with_rule(rule)
        };
        assert_eq!(code(&count(json!({}))), "count_needs_a_limit");
        assert_eq!(
            code(&count(json!({"min": 5, "max": 2}))),
            "count_min_above_max"
        );
        assert_eq!(
            code(&count(json!({"max": 100_001}))),
            "count_limit_out_of_range"
        );
        assert!(parsed(&count(json!({"max": 100_000}))).is_ok());
        assert!(parsed(&count(json!({"min": 0}))).is_ok());
        let fact = |op: &str, value: Option<Value>| {
            let mut rule = json!({"id":"a","title":"t","kind":"fact","fact":"fw_version","op":op});
            if let Some(value) = value {
                rule["value"] = value;
            }
            with_rule(rule)
        };
        assert!(parsed(&fact("present", None)).is_ok());
        assert_eq!(code(&fact("present", Some(json!(1)))), "value_not_allowed");
        assert_eq!(code(&fact("equals", None)), "value_required");
        assert!(parsed(&fact("equals", Some(json!("17.9")))).is_ok());
        assert!(parsed(&fact("not_equals", Some(json!(true)))).is_ok());
        assert_eq!(
            code(&fact("equals", Some(json!([1])))),
            "invalid_fact_value"
        );
        assert_eq!(code(&fact("equals", Some(json!(null)))), "value_required");
        assert!(parsed(&fact("in", Some(json!(["a", "b"])))).is_ok());
        assert_eq!(code(&fact("in", Some(json!([])))), "invalid_fact_value");
        let many: Vec<usize> = (0..=MAX_IN_VALUES).collect();
        assert_eq!(code(&fact("in", Some(json!(many)))), "invalid_fact_value");
        assert!(parsed(&fact("gte", Some(json!(3)))).is_ok());
        assert_eq!(code(&fact("gte", Some(json!("3")))), "invalid_fact_value");
        assert_eq!(
            code(&fact("lte", Some(json!(u64::MAX)))),
            "invalid_fact_value"
        );
        assert_eq!(
            code(&fact("matches", Some(json!("(?=x)")))),
            "pattern_invalid"
        );
        assert!(parsed(&fact("matches", Some(json!("^17\\.")))).is_ok());
        let mut value = fact("present", None);
        value["rules"][0]["fact"] = json!("Fw");
        assert_eq!(code(&value), "invalid_fact_name");
        // `when` usa as mesmas condicoes.
        let mut value = fact("present", None);
        value["rules"][0]["when"] = json!([{"fact": "vendor", "op": "equals", "value": "cisco"}]);
        assert!(parsed(&value).is_ok());
        value["rules"][0]["when"] = json!([{"fact": "vendor", "op": "gte", "value": "x"}]);
        assert_eq!(code(&value), "invalid_fact_value");
        value["rules"][0]["when"] = json!([]);
        assert_eq!(code(&value), "when_count_out_of_range");
    }

    #[test]
    fn remediation_is_a_reference_with_literal_parameters() {
        let mut value = base();
        value["rules"][0]["remediation"] =
            json!({"action": "set_ntp", "params": {"server": "192.0.2.1"}});
        assert!(parsed(&value).is_ok());
        value["rules"][0]["auto"] = json!(true);
        assert!(parsed(&value).is_ok(), "auto com acao e valido");
        value["rules"][0]
            .as_object_mut()
            .unwrap()
            .remove("remediation");
        assert_eq!(code(&value), "auto_without_remediation");
        // Comando nao e campo; nome de acao e vocabulario fechado; valor sem controle/invisivel.
        let mut value = base();
        value["rules"][0]["remediation"] = json!({"action": "set_ntp", "commands": ["x"]});
        assert_eq!(code(&value), "unknown_field");
        value["rules"][0]["remediation"] = json!({"action": "Set NTP"});
        assert_eq!(code(&value), "invalid_action_name");
        value["rules"][0]["remediation"] = json!({"action": "a", "params": {"p": "x\u{0}y"}});
        assert_eq!(code(&value), "invalid_param_value");
        value["rules"][0]["remediation"] = json!({"action": "a", "params": {"p": "x\ny"}});
        assert_eq!(code(&value), "invalid_param_value");
        value["rules"][0]["remediation"] = json!({"action": "a", "params": {"p": "x\u{202e}y"}});
        assert_eq!(code(&value), "invalid_param_value");
        value["rules"][0]["remediation"] = json!({"action": "a", "params": {"P": "x"}});
        assert_eq!(code(&value), "invalid_param_name");
    }

    #[test]
    fn the_literals_for_the_secret_scan_are_values_not_labels_or_patterns() {
        let mut value = base();
        value["description"] = json!("Descricao");
        value["rules"] = json!([{
            "id": "a", "title": "Titulo", "kind": "block_present", "open": "^open-regex",
            "extent": {"by": "indent"},
            "contains": [{"text": "contem literal", "match": "exact"}, {"text": "regex-contem", "match": "regex"}],
            "remediation": {"action": "act", "params": {"p": "valor-param"}}
        }]);
        let parsed = parsed(&value).expect("valid");
        let texts: Vec<&str> = parsed
            .policy
            .literals()
            .into_iter()
            .map(|(_, t)| t)
            .collect();
        assert!(texts.contains(&"contem literal"));
        assert!(texts.contains(&"valor-param"));
        // Rotulos nao sao valores: nome, titulo e descricao nao entram na varredura.
        assert!(
            !texts.contains(&"Titulo") && !texts.contains(&"Descricao") && !texts.contains(&"Base")
        );
        assert!(!texts.contains(&"^open-regex") && !texts.contains(&"regex-contem"));
        // As fontes de regex (e so elas) saem de `regex_sources`, inclusive `matches` de fato e de `when`.
        let sources: Vec<&str> = parsed
            .policy
            .regex_sources()
            .into_iter()
            .map(|(_, t)| t)
            .collect();
        assert!(sources.contains(&"^open-regex") && sources.contains(&"regex-contem"));
        assert!(!sources.contains(&"contem literal") && !sources.contains(&"valor-param"));
    }

    #[test]
    fn a_matches_value_is_a_regex_source_and_not_a_literal() {
        let mut value = base();
        value["rules"] = json!([{
            "id": "a", "title": "t", "kind": "fact", "fact": "banner", "op": "matches",
            "value": "^aviso \\S+$",
            "when": [{"fact": "os", "op": "matches", "value": "^ios"}, {"fact": "role", "op": "equals", "value": "core"}]
        }]);
        let parsed = parsed(&value).expect("valid");
        let literals: Vec<&str> = parsed
            .policy
            .literals()
            .into_iter()
            .map(|(_, t)| t)
            .collect();
        let sources: Vec<&str> = parsed
            .policy
            .regex_sources()
            .into_iter()
            .map(|(_, t)| t)
            .collect();
        assert_eq!(literals, ["core"]);
        assert_eq!(sources, ["^aviso \\S+$", "^ios"]);
    }
}
