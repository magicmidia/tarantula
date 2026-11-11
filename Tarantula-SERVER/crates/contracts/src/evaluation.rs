//! Motor de avaliacao de politicas (OND-04, 04-T3; DEC-015/105/129; ARQUITETURA "Conformidade").
//!
//! NUCLEO PURO E DETERMINISTICO: sem relogio, sem I/O, sem aleatoriedade. O instante da avaliacao e
//! um ARGUMENTO (regras temporais reproduziveis) e o orcamento de trabalho e contado pelo proprio
//! motor, nunca medido em segundos: a mesma entrada produz a mesma saida byte a byte, na producao e
//! na simulacao (04-T4 chama esta mesma funcao; proibido ter duas implementacoes).
//!
//! * Entrada: a representacao SANITIZADA da versao corrente (nunca a bruta), os fatos do ativo, as
//!   excecoes nao revogadas e o instante. Idade do dado: o MINIMO entre o instante observado e o de
//!   recebimento (um relogio adiantado nao rejuvenesce o dado, DEC-036), nunca maior que a propria
//!   avaliacao.
//! * Saida: um resultado por regra (`compliant`, `violation`, `not_applicable`, `insufficient_data`,
//!   `error`), ordenados pelo id da regra (a ordem do documento nao muda nada), com explicacao em
//!   CODIGO + parametros (nunca texto livre montado com conteudo de equipamento) e evidencia
//!   sanitizada: linhas da representacao sanitizada, cada uma varrida por `is_secret` (a varredura
//!   de segredos do SERVER, injetada para o nucleo continuar sem dependencia do SERVER) e trocada por
//!   `[redacted:suspected_secret]` quando suspeita.
//! * Dado ausente NUNCA e conformidade: sem versao, versao ou fato velho demais, fato ausente =>
//!   `insufficient_data`. Tipo inesperado, regex que nao compila, entrada acima do teto e estouro do
//!   orcamento => `error` com codigo estavel.
//! * Impressao digital: SHA-256 com prefixo de tamanho em cada campo (dominio, organizacao, ativo,
//!   politica, revisao, regra, a versao ou o HASH DO VALOR dos fatos que a regra consultou, resultado,
//!   motivo e evidencia canonica). Nem `evaluated_at` nem `observed_at` entram: reavaliar as mesmas
//!   entradas, ou coletar de novo o mesmo valor, da a mesma impressao digital (a idade entra pelo
//!   resultado).
//! * Regex so por `pattern::compile` (tempo linear; o mesmo codigo e os mesmos tetos do AGENT).

use std::collections::{BTreeMap, BTreeSet};

use regex::Regex;
use ring::digest::{Context, SHA256};
use serde_json::{Value, json};
use tarantula_device_model::{canonical_bytes, hex, pattern, printable, sha256};

use crate::policy::{ExtentBy, Kind, Line, Match, Op, Policy, Quantifier, Rule, Severity};

pub const FINGERPRINT_DOMAIN: &[u8] = b"tarantula/compliance-result/v1";
/// Provisorios (DEC-015: sem capacidade medida; o numero medido fica em `04-T3-avaliacao.md`).
pub const MAX_INPUT_BYTES: usize = 16 * 1024 * 1024;
pub const MAX_INPUT_LINES: usize = 400_000;
/// Soma de (execucoes de regex ou comparacoes) por linha; cada linha custa `1 + bytes / 1024`.
pub const MAX_WORK_UNITS: u64 = 64_000_000;
pub const MAX_EVIDENCE_LINES: usize = 20;
pub const MAX_EVIDENCE_LINE_CHARS: usize = 256;
/// Bytes do JSON da evidencia no formato textual do `jsonb` (`octet_length(evidence::text)`, o que o
/// CHECK do banco mede: 4096). Folga documentada de 96 bytes sobre o CHECK.
pub const MAX_EVIDENCE_BYTES: usize = 4000;
/// Idade maxima padrao do dado (7 dias, provisorio) quando a politica nao a define.
pub const DEFAULT_MAX_DATA_AGE_SECONDS: i64 = 604_800;
pub const REDACTED_LINE: &str = "[redacted:suspected_secret]";

#[derive(Clone, Copy, Debug, Eq, Ord, PartialEq, PartialOrd)]
pub enum Outcome {
    Compliant,
    Violation,
    NotApplicable,
    InsufficientData,
    Error,
}

impl Outcome {
    pub fn as_str(self) -> &'static str {
        match self {
            Self::Compliant => "compliant",
            Self::Violation => "violation",
            Self::NotApplicable => "not_applicable",
            Self::InsufficientData => "insufficient_data",
            Self::Error => "error",
        }
    }
}

pub fn severity_str(severity: Severity) -> &'static str {
    match severity {
        Severity::Critical => "critical",
        Severity::Medium => "medium",
        Severity::Low => "low",
    }
}

/// Tetos de uma avaliacao. `Default` sao os do contrato; os testes usam tetos pequenos.
#[derive(Clone, Copy, Debug)]
pub struct Limits {
    pub max_input_bytes: usize,
    pub max_input_lines: usize,
    pub max_work_units: u64,
}

impl Default for Limits {
    fn default() -> Self {
        Self {
            max_input_bytes: MAX_INPUT_BYTES,
            max_input_lines: MAX_INPUT_LINES,
            max_work_units: MAX_WORK_UNITS,
        }
    }
}

/// Uma revisao pronta para avaliar: o documento e as expressoes regulares compiladas UMA vez (o
/// SERVER guarda isto em cache por `document_sha256`).
pub struct Compiled {
    policy: Policy,
    document_sha256: [u8; 32],
    regexes: BTreeMap<String, Regex>,
    broken: BTreeSet<String>,
}

impl Compiled {
    pub fn new(policy: Policy, document_sha256: [u8; 32]) -> Self {
        let mut regexes = BTreeMap::new();
        let mut broken = BTreeSet::new();
        for rule in &policy.rules {
            for source in rule_sources(rule) {
                if regexes.contains_key(source) || broken.contains(source) {
                    continue;
                }
                match pattern::compile(source) {
                    Ok(regex) => {
                        regexes.insert(source.to_owned(), regex);
                    }
                    Err(_) => {
                        broken.insert(source.to_owned());
                    }
                }
            }
        }
        Self {
            policy,
            document_sha256,
            regexes,
            broken,
        }
    }

    pub fn policy(&self) -> &Policy {
        &self.policy
    }

    pub fn document_sha256(&self) -> &[u8; 32] {
        &self.document_sha256
    }
}

struct Cond<'a> {
    fact: &'a str,
    op: Op,
    value: Option<&'a Value>,
}

fn conditions(rule: &Rule) -> Vec<Cond<'_>> {
    let mut out = Vec::new();
    if let (Kind::Fact, Some(fact), Some(op)) = (rule.kind, rule.fact.as_deref(), rule.op) {
        out.push(Cond {
            fact,
            op,
            value: rule.value.as_ref(),
        });
    }
    for condition in rule.when.iter().flatten() {
        out.push(Cond {
            fact: condition.fact.as_str(),
            op: condition.op,
            value: condition.value.as_ref(),
        });
    }
    out
}

/// Todas as fontes de expressao regular que a regra usa.
fn rule_sources(rule: &Rule) -> Vec<&str> {
    let mut out: Vec<&str> = Vec::new();
    for line in [&rule.lines, &rule.contains, &rule.forbids]
        .into_iter()
        .flatten()
        .flatten()
    {
        if line.matching == Match::Regex {
            out.push(line.text.as_str());
        }
    }
    out.extend(rule.open.as_deref());
    out.extend(
        rule.extent
            .as_ref()
            .and_then(|extent| extent.close.as_deref()),
    );
    out.extend(rule.pattern.as_deref());
    for cond in conditions(rule) {
        if let (Op::Matches, Some(Value::String(source))) = (cond.op, cond.value) {
            out.push(source.as_str());
        }
    }
    out
}

// ---------------------------------------------------------------------------------------------
// Entrada
// ---------------------------------------------------------------------------------------------

/// A configuracao corrente do ativo, como o SERVER a leu.
pub enum ConfigInput<'a> {
    /// O ativo nao tem versao.
    Missing,
    /// Ha versao mas o conteudo nao pode ser lido ou nao confere com o hash: falha fechada.
    Unreadable {
        version_id: &'a [u8],
    },
    /// O conteudo passa do teto de bytes: nem e lido (o SERVER nao carrega um arquivo desse tamanho).
    Oversized {
        version_id: &'a [u8],
    },
    Present(Config<'a>),
}

pub struct Config<'a> {
    pub version_id: &'a [u8],
    /// A representacao SANITIZADA.
    pub text: &'a str,
    /// Instante da ultima coleta bem-sucedida (com ou sem conteudo novo), segundos Unix.
    pub observed_at: i64,
    /// Instante central em que essa coleta foi recebida, quando o SERVER o conhece.
    pub received_at: Option<i64>,
    /// A ultima tentativa falhou (a versao pode estar envelhecendo por isso).
    pub last_attempt_failed: bool,
}

#[derive(Clone, Debug)]
pub struct Fact {
    pub name: String,
    pub value: Value,
    pub observed_at: i64,
    pub received_at: Option<i64>,
}

/// Excecao nao revogada; quem decide se vale e o nucleo (`valid_until` > instante da avaliacao).
#[derive(Clone, Debug)]
pub struct Exception {
    pub id: String,
    /// `None` = todas as regras da politica.
    pub rule_id: Option<String>,
    pub valid_until: i64,
}

/// A ultima coleta BEM-SUCEDIDA do ativo (com ou sem conteudo novo), como o SERVER a conhece. E ela que
/// `present` e `absent` julgam: a chave veio, ou nao, na ultima coleta fresca (os fatos guardam o ultimo
/// valor de cada nome, entao um fato mais velho que esta coleta nao veio nela).
#[derive(Clone, Copy, Debug)]
pub struct Collection {
    pub observed_at: i64,
    pub received_at: Option<i64>,
}

pub struct AssetInput<'a> {
    pub organization_id: &'a str,
    pub asset_id: &'a str,
    pub policy_id: &'a str,
    pub revision: i64,
    pub config: ConfigInput<'a>,
    pub collection: Option<Collection>,
    pub facts: &'a [Fact],
    pub exceptions: &'a [Exception],
}

// ---------------------------------------------------------------------------------------------
// Saida
// ---------------------------------------------------------------------------------------------

#[derive(Clone, Debug, Default, Eq, PartialEq)]
pub struct Explanation {
    pub code: &'static str,
    pub params: BTreeMap<&'static str, Value>,
}

#[derive(Clone, Debug, Default, Eq, PartialEq)]
pub struct Evidence {
    /// `(numero da linha a partir de 1, texto)`; o texto vem da representacao sanitizada.
    pub lines: Vec<(usize, String)>,
    /// Linhas que nao couberam nos tetos (visivel, nunca perdido em silencio).
    pub omitted: usize,
    /// Linhas trocadas por `[redacted:suspected_secret]`.
    pub redacted: usize,
}

impl Evidence {
    fn add(&mut self, line_no: usize, text: &str, is_secret: &dyn Fn(&str) -> bool) {
        if self.lines.len() >= MAX_EVIDENCE_LINES {
            self.omitted += 1;
            return;
        }
        let secret = is_secret(text);
        let shown = if secret {
            REDACTED_LINE.to_owned()
        } else {
            printable(text, MAX_EVIDENCE_LINE_CHARS)
        };
        self.redacted += usize::from(secret);
        self.lines.push((line_no, shown));
    }
}

/// Bytes do texto que o PostgreSQL imprime para um `jsonb` (`octet_length(valor::text)`): o JSON compacto
/// mais um espaco depois de cada `:` e de cada `,` (o escape de `"`, `\` e controle e o do `serde_json`).
pub fn jsonb_text_len(value: &Value) -> usize {
    match value {
        Value::Array(items) => {
            2 + items.iter().map(jsonb_text_len).sum::<usize>() + 2 * items.len().saturating_sub(1)
        }
        Value::Object(map) => {
            2 + map
                .iter()
                .map(|(key, item)| {
                    serde_json::to_string(key).map_or(0, |quoted| quoted.len())
                        + 2
                        + jsonb_text_len(item)
                })
                .sum::<usize>()
                + 2 * map.len().saturating_sub(1)
        }
        other => other.to_string().len(),
    }
}

#[derive(Clone, Debug, Eq, PartialEq)]
pub struct RuleResult {
    pub rule_id: String,
    pub outcome: Outcome,
    pub severity: Severity,
    pub reason: Option<&'static str>,
    pub explanation: Explanation,
    pub evidence: Evidence,
    /// A versao de configuracao que a regra consultou (se consultou e ela existe).
    pub config_version_id: Option<Vec<u8>>,
    pub fingerprint: [u8; 32],
}

impl RuleResult {
    /// Tira as ultimas linhas da evidencia ate o JSON caber no que o banco aceita (visivel em `omitted`,
    /// nunca em silencio): o tamanho e medido pelo MESMO criterio do CHECK, ja com o escape e a explicacao.
    fn fit(&mut self) {
        while jsonb_text_len(&self.evidence_json()) > MAX_EVIDENCE_BYTES {
            let Some((_, text)) = self.evidence.lines.pop() else {
                break;
            };
            self.evidence.omitted += 1;
            if text == REDACTED_LINE {
                self.evidence.redacted = self.evidence.redacted.saturating_sub(1);
            }
        }
    }

    /// O que o SERVER guarda em `compliance_results.evidence` e o que entra na impressao digital.
    pub fn evidence_json(&self) -> Value {
        let params: serde_json::Map<String, Value> = self
            .explanation
            .params
            .iter()
            .map(|(key, value)| ((*key).to_owned(), value.clone()))
            .collect();
        json!({
            "explanation": {"code": self.explanation.code, "params": params},
            "lines": self.evidence.lines.iter()
                .map(|(line_no, text)| json!({"line_no": line_no, "text": text}))
                .collect::<Vec<_>>(),
            "omitted": self.evidence.omitted,
            "redacted": self.evidence.redacted,
        })
    }
}

// ---------------------------------------------------------------------------------------------
// Impressao digital
// ---------------------------------------------------------------------------------------------

fn field(context: &mut Context, bytes: &[u8]) {
    context.update(&(bytes.len() as u64).to_be_bytes());
    context.update(bytes);
}

#[allow(clippy::too_many_arguments)]
fn fingerprint(
    input: &AssetInput<'_>,
    rule_id: &str,
    config_ref: &[u8],
    facts_ref: &str,
    outcome: Outcome,
    reason: Option<&str>,
    evidence_sha256: &[u8],
) -> [u8; 32] {
    let mut context = Context::new(&SHA256);
    field(&mut context, FINGERPRINT_DOMAIN);
    field(&mut context, input.organization_id.as_bytes());
    field(&mut context, input.asset_id.as_bytes());
    field(&mut context, input.policy_id.as_bytes());
    field(&mut context, &input.revision.to_be_bytes());
    field(&mut context, rule_id.as_bytes());
    field(&mut context, config_ref);
    field(&mut context, facts_ref.as_bytes());
    field(&mut context, outcome.as_str().as_bytes());
    field(&mut context, reason.unwrap_or("").as_bytes());
    field(&mut context, evidence_sha256);
    let mut out = [0_u8; 32];
    out.copy_from_slice(context.finish().as_ref());
    out
}

// ---------------------------------------------------------------------------------------------
// Avaliacao
// ---------------------------------------------------------------------------------------------

/// O orcamento estourou: o trabalho da regra e abandonado.
struct Stop;

struct Budget {
    used: u64,
    max: u64,
    exceeded: bool,
}

impl Budget {
    fn spend(&mut self, text: &str) -> Result<(), Stop> {
        if self.exceeded {
            return Err(Stop);
        }
        self.used = self.used.saturating_add(1 + (text.len() / 1024) as u64);
        if self.used > self.max {
            self.exceeded = true;
            return Err(Stop);
        }
        Ok(())
    }
}

struct Verdict {
    outcome: Outcome,
    reason: Option<&'static str>,
    explanation: Explanation,
    evidence: Evidence,
    uses_config: bool,
    /// Os fatos que a regra consultou e se leu o VALOR deles (`present`/`absent` so olham a chave).
    facts: Vec<(String, bool)>,
}

fn explain(code: &'static str, params: &[(&'static str, Value)]) -> Explanation {
    Explanation {
        code,
        params: params.iter().cloned().collect(),
    }
}

impl Verdict {
    fn new(outcome: Outcome, reason: Option<&'static str>, explanation: Explanation) -> Self {
        Self {
            outcome,
            reason,
            explanation,
            evidence: Evidence::default(),
            uses_config: false,
            facts: Vec::new(),
        }
    }

    fn compliant(code: &'static str) -> Self {
        Self::new(Outcome::Compliant, None, explain(code, &[]))
    }

    fn violation(explanation: Explanation, evidence: Evidence) -> Self {
        let mut verdict = Self::new(Outcome::Violation, None, explanation);
        verdict.evidence = evidence;
        verdict
    }

    fn error(reason: &'static str) -> Self {
        Self::new(Outcome::Error, Some(reason), explain(reason, &[]))
    }

    fn insufficient(reason: &'static str, params: &[(&'static str, Value)]) -> Self {
        Self::new(
            Outcome::InsufficientData,
            Some(reason),
            explain(reason, params),
        )
    }
}

/// Por que uma condicao de fato nao pode ser decidida.
enum Unavailable {
    Missing(String),
    Stale(String),
    Type(String),
    Budget,
}

enum ConfigView<'a> {
    Missing,
    Unreadable,
    TooLarge,
    Stale {
        failed: bool,
    },
    /// `blank`: nenhuma linha com conteudo (a coleta veio vazia).
    Ready {
        lines: Vec<&'a str>,
        blank: bool,
    },
}

struct Engine<'a> {
    compiled: &'a Compiled,
    evaluated_at: i64,
    max_age: i64,
    facts: BTreeMap<&'a str, &'a Fact>,
    collection: Option<Collection>,
    config: ConfigView<'a>,
    config_version: Option<&'a [u8]>,
    budget: Budget,
    is_secret: &'a dyn Fn(&str) -> bool,
}

/// `true` quando a referencia (o mais antigo entre observado, recebido e a propria avaliacao) tem
/// mais idade que o teto.
fn is_stale(observed: i64, received: Option<i64>, evaluated_at: i64, max_age: i64) -> bool {
    let reference = observed.min(received.unwrap_or(observed)).min(evaluated_at);
    evaluated_at.saturating_sub(reference) > max_age
}

/// Avalia todas as regras da revisao para um ativo. Mesmo argumento, mesma saida.
pub fn evaluate(
    compiled: &Compiled,
    input: &AssetInput<'_>,
    evaluated_at: i64,
    is_secret: &dyn Fn(&str) -> bool,
) -> Vec<RuleResult> {
    evaluate_with(compiled, input, evaluated_at, &Limits::default(), is_secret)
}

pub fn evaluate_with(
    compiled: &Compiled,
    input: &AssetInput<'_>,
    evaluated_at: i64,
    limits: &Limits,
    is_secret: &dyn Fn(&str) -> bool,
) -> Vec<RuleResult> {
    let max_age = compiled
        .policy
        .max_data_age_seconds
        .map_or(DEFAULT_MAX_DATA_AGE_SECONDS, i64::from);
    let (config, config_version) = match &input.config {
        ConfigInput::Missing => (ConfigView::Missing, None),
        ConfigInput::Unreadable { version_id } => (ConfigView::Unreadable, Some(*version_id)),
        ConfigInput::Oversized { version_id } => (ConfigView::TooLarge, Some(*version_id)),
        ConfigInput::Present(config) => {
            let view = if is_stale(
                config.observed_at,
                config.received_at,
                evaluated_at,
                max_age,
            ) {
                ConfigView::Stale {
                    failed: config.last_attempt_failed,
                }
            } else if config.text.len() > limits.max_input_bytes {
                ConfigView::TooLarge
            } else {
                let lines: Vec<&str> = config
                    .text
                    .lines()
                    .take(limits.max_input_lines + 1)
                    .collect();
                if lines.len() > limits.max_input_lines {
                    ConfigView::TooLarge
                } else {
                    let blank = lines.iter().all(|line| line.trim().is_empty());
                    ConfigView::Ready { lines, blank }
                }
            };
            (view, Some(config.version_id))
        }
    };
    let mut engine = Engine {
        compiled,
        evaluated_at,
        max_age,
        facts: input
            .facts
            .iter()
            .map(|fact| (fact.name.as_str(), fact))
            .collect(),
        collection: input.collection,
        config,
        config_version,
        budget: Budget {
            used: 0,
            max: limits.max_work_units,
            exceeded: false,
        },
        is_secret,
    };
    // A ordem do documento nao muda nada: o orcamento e gasto na ordem do id da regra.
    let mut rules: Vec<&Rule> = compiled.policy.rules.iter().collect();
    rules.sort_by(|a, b| a.id.cmp(&b.id));
    rules
        .into_iter()
        .map(|rule| {
            let verdict = engine.rule(rule, input);
            seal(compiled, input, rule, verdict, &engine)
        })
        .collect()
}

/// Todas as regras da revisao como `error` com o `code` estavel: o que o SERVER grava quando ele mesmo nao
/// consegue avaliar o par (falha propria, nunca `compliant`). Sem dado do ativo, sem relogio.
pub fn evaluate_failed(
    compiled: &Compiled,
    input: &AssetInput<'_>,
    code: &'static str,
) -> Vec<RuleResult> {
    let engine = Engine {
        compiled,
        evaluated_at: 0,
        max_age: 0,
        facts: BTreeMap::new(),
        collection: None,
        config: ConfigView::Missing,
        config_version: None,
        budget: Budget {
            used: 0,
            max: 0,
            exceeded: false,
        },
        is_secret: &|_| false,
    };
    let mut rules: Vec<&Rule> = compiled.policy.rules.iter().collect();
    rules.sort_by(|a, b| a.id.cmp(&b.id));
    rules
        .into_iter()
        .map(|rule| seal(compiled, input, rule, Verdict::error(code), &engine))
        .collect()
}

fn seal(
    compiled: &Compiled,
    input: &AssetInput<'_>,
    rule: &Rule,
    verdict: Verdict,
    engine: &Engine<'_>,
) -> RuleResult {
    let severity = rule.severity.unwrap_or(compiled.policy.default_severity);
    let config_ref: &[u8] = if verdict.uses_config {
        engine.config_version.unwrap_or(&[])
    } else {
        &[]
    };
    // Os fatos entram pelo HASH DO VALOR (nunca por `observed_at`: uma coleta repetida do mesmo valor nao
    // e mudanca; a idade ja entra pelo resultado). Quem so olha a chave (`present`/`absent`) entra sem valor.
    let mut facts_used: BTreeMap<&str, bool> = BTreeMap::new();
    for (name, reads_value) in &verdict.facts {
        *facts_used.entry(name.as_str()).or_default() |= *reads_value;
    }
    let facts_ref = facts_used
        .iter()
        .filter_map(|(name, reads_value)| {
            engine.facts.get(name).map(|fact| {
                if *reads_value {
                    let bytes = canonical_bytes(&fact.value)
                        .unwrap_or_else(|_| fact.value.to_string().into_bytes());
                    format!("{name}:{}", hex(&sha256(&bytes)))
                } else {
                    format!("{name}:")
                }
            })
        })
        .collect::<Vec<_>>()
        .join("\n");
    let mut result = RuleResult {
        rule_id: rule.id.clone(),
        outcome: verdict.outcome,
        severity,
        reason: verdict.reason,
        explanation: verdict.explanation,
        evidence: verdict.evidence,
        config_version_id: (verdict.uses_config)
            .then(|| engine.config_version.map(<[u8]>::to_vec))
            .flatten(),
        fingerprint: [0; 32],
    };
    result.fit();
    // O JSON da evidencia so tem inteiros e texto: a forma canonica nao falha; se falhasse, a
    // impressao digital ficaria sem a evidencia e o resultado seria outro (nunca `compliant`).
    let canonical = canonical_bytes(&result.evidence_json()).unwrap_or_default();
    let mut evidence_hash = Context::new(&SHA256);
    evidence_hash.update(&canonical);
    result.fingerprint = fingerprint(
        input,
        &rule.id,
        config_ref,
        &facts_ref,
        result.outcome,
        result.reason,
        evidence_hash.finish().as_ref(),
    );
    result
}

impl Engine<'_> {
    fn regex(&self, source: &str) -> Option<&Regex> {
        self.compiled.regexes.get(source)
    }

    fn line_hit(&mut self, line: &Line, text: &str) -> Result<bool, Stop> {
        self.budget.spend(text)?;
        Ok(match line.matching {
            Match::Exact => text.trim() == line.text,
            Match::Regex => self
                .regex(&line.text)
                .is_some_and(|regex| regex.is_match(text)),
        })
    }

    fn rule(&mut self, rule: &Rule, input: &AssetInput<'_>) -> Verdict {
        // 1. Excecao vigente: a regra nao e avaliada (nunca vira `compliant`).
        if let Some(exception) = input
            .exceptions
            .iter()
            .filter(|exception| {
                exception.valid_until > self.evaluated_at
                    && exception
                        .rule_id
                        .as_deref()
                        .is_none_or(|rule_id| rule_id == rule.id)
            })
            .min_by(|a, b| a.id.cmp(&b.id))
        {
            return Verdict::new(
                Outcome::NotApplicable,
                Some("excepted"),
                explain("excepted", &[("exception_id", json!(exception.id))]),
            );
        }
        // 2. `when`: falso em qualquer condicao => nao se aplica; indecidivel => nao conforme.
        let mut facts: Vec<(String, bool)> = Vec::new();
        if let Some(when) = &rule.when {
            let mut undecided: Option<Unavailable> = None;
            let mut inapplicable = false;
            for condition in when {
                facts.push((condition.fact.clone(), reads_value(condition.op)));
                let cond = Cond {
                    fact: &condition.fact,
                    op: condition.op,
                    value: condition.value.as_ref(),
                };
                match self.condition(&cond) {
                    Ok(true) => {}
                    Ok(false) => inapplicable = true,
                    Err(why) => {
                        // Erro de tipo vence "dado ausente" (o mais grave primeiro).
                        if undecided.is_none() || matches!(why, Unavailable::Type(_)) {
                            undecided = Some(why);
                        }
                    }
                }
            }
            if inapplicable {
                let mut verdict = Verdict::new(
                    Outcome::NotApplicable,
                    Some("when_false"),
                    explain("when_false", &[]),
                );
                verdict.facts = facts;
                return verdict;
            }
            if let Some(why) = undecided {
                let mut verdict = unavailable(why);
                verdict.facts = facts;
                return verdict;
            }
        }
        let mut verdict = match rule.kind {
            Kind::Fact => self.fact_rule(rule),
            Kind::LinesPresent
            | Kind::LinesAbsent
            | Kind::BlockPresent
            | Kind::BlockAbsent
            | Kind::Count => self.config_rule(rule),
        };
        verdict.facts.extend(facts);
        verdict
    }

    fn fact_rule(&mut self, rule: &Rule) -> Verdict {
        let (Some(fact), Some(op)) = (rule.fact.as_deref(), rule.op) else {
            return Verdict::error("rule_malformed");
        };
        let cond = Cond {
            fact,
            op,
            value: rule.value.as_ref(),
        };
        let mut verdict = match self.condition(&cond) {
            Ok(true) => Verdict::compliant("fact_matches"),
            Ok(false) => Verdict::violation(
                explain(
                    "fact_mismatch",
                    &[("fact", json!(fact)), ("op", json!(op_str(op)))],
                ),
                Evidence::default(),
            ),
            Err(why) => unavailable(why),
        };
        verdict.facts.push((fact.to_owned(), reads_value(op)));
        verdict
    }

    /// `present`/`absent`: a chave veio, ou nao, na ULTIMA coleta bem-sucedida (a 03-T12 proibe `null` nos
    /// fatos, entao nao ha "chave presente sem valor"). Sem coleta, ou com coleta velha, nao se sabe:
    /// `insufficient_data`, nunca conformidade.
    fn presence(&self, cond: &Cond<'_>) -> Result<bool, Unavailable> {
        let name = cond.fact.to_owned();
        let Some(collection) = self.collection else {
            return Err(Unavailable::Missing(name));
        };
        if is_stale(
            collection.observed_at,
            collection.received_at,
            self.evaluated_at,
            self.max_age,
        ) {
            return Err(Unavailable::Stale(name));
        }
        let listed = self
            .facts
            .get(cond.fact)
            .is_some_and(|fact| fact.observed_at >= collection.observed_at);
        Ok(listed == (cond.op == Op::Present))
    }

    fn condition(&mut self, cond: &Cond<'_>) -> Result<bool, Unavailable> {
        if matches!(cond.op, Op::Present | Op::Absent) {
            return self.presence(cond);
        }
        let name = cond.fact.to_owned();
        let Some(fact) = self.facts.get(cond.fact).copied() else {
            return Err(Unavailable::Missing(name));
        };
        if is_stale(
            fact.observed_at,
            fact.received_at,
            self.evaluated_at,
            self.max_age,
        ) {
            return Err(Unavailable::Stale(name));
        }
        let value = &fact.value;
        let wrong = || Unavailable::Type(cond.fact.to_owned());
        match cond.op {
            Op::Present | Op::Absent => Err(Unavailable::Type(name)),
            Op::Equals | Op::NotEquals => {
                let expected = cond.value.ok_or_else(wrong)?;
                if !same_scalar_type(value, expected) {
                    return Err(wrong());
                }
                Ok((value == expected) == (cond.op == Op::Equals))
            }
            Op::In => {
                let Some(Value::Array(options)) = cond.value else {
                    return Err(wrong());
                };
                if !options.iter().any(|option| same_scalar_type(value, option)) {
                    return Err(wrong());
                }
                Ok(options.iter().any(|option| option == value))
            }
            Op::Matches => {
                let (Value::String(text), Some(Value::String(source))) = (value, cond.value) else {
                    return Err(wrong());
                };
                // Mesmo teto de trabalho das linhas: o fato vem do equipamento.
                self.budget
                    .spend(text)
                    .map_err(|Stop| Unavailable::Budget)?;
                Ok(self.regex(source).is_some_and(|regex| regex.is_match(text)))
            }
            Op::Gte | Op::Lte => {
                let (Some(actual), Some(limit)) =
                    (value.as_i64(), cond.value.and_then(Value::as_i64))
                else {
                    return Err(wrong());
                };
                Ok(if cond.op == Op::Gte {
                    actual >= limit
                } else {
                    actual <= limit
                })
            }
        }
    }

    fn config_rule(&mut self, rule: &Rule) -> Verdict {
        let mut verdict = self.config_rule_inner(rule);
        verdict.uses_config = true;
        verdict
    }

    fn config_rule_inner(&mut self, rule: &Rule) -> Verdict {
        match &self.config {
            ConfigView::Missing => return Verdict::insufficient("no_version", &[]),
            ConfigView::Unreadable => return Verdict::error("version_unreadable"),
            ConfigView::TooLarge => return Verdict::error("input_too_large"),
            ConfigView::Stale { failed: true } => {
                return Verdict::insufficient("collection_failed", &[]);
            }
            ConfigView::Stale { failed: false } => return Verdict::insufficient("stale", &[]),
            ConfigView::Ready { blank: true, .. } if needs_content(rule) => {
                return Verdict::insufficient("empty_configuration", &[]);
            }
            ConfigView::Ready { .. } => {}
        }
        if rule_sources(rule)
            .into_iter()
            .any(|source| self.compiled.broken.contains(source))
        {
            return Verdict::error("pattern_invalid");
        }
        // As linhas ficam fora de `self` durante a regra (o orcamento e emprestado mutavel).
        let ConfigView::Ready { lines, blank } =
            std::mem::replace(&mut self.config, ConfigView::Missing)
        else {
            return Verdict::error("rule_malformed");
        };
        let outcome = self.scan(rule, &lines);
        self.config = ConfigView::Ready { lines, blank };
        outcome.unwrap_or_else(|Stop| Verdict::error("work_budget_exceeded"))
    }

    fn scan(&mut self, rule: &Rule, lines: &[&str]) -> Result<Verdict, Stop> {
        let secret = self.is_secret;
        match rule.kind {
            Kind::LinesPresent => {
                let wanted = rule.lines.as_deref().unwrap_or_default();
                let mut missing = Vec::new();
                for (index, line) in wanted.iter().enumerate() {
                    let mut found = false;
                    for text in lines {
                        if self.line_hit(line, text)? {
                            found = true;
                            break;
                        }
                    }
                    if !found {
                        missing.push(json!(index));
                    }
                }
                Ok(if missing.is_empty() {
                    Verdict::compliant("lines_present")
                } else {
                    Verdict::violation(
                        explain("line_missing", &[("indexes", Value::Array(missing))]),
                        Evidence::default(),
                    )
                })
            }
            Kind::LinesAbsent => {
                let forbidden = rule.lines.as_deref().unwrap_or_default();
                let mut evidence = Evidence::default();
                let mut found = 0_usize;
                for (number, text) in lines.iter().enumerate() {
                    for line in forbidden {
                        if self.line_hit(line, text)? {
                            found += 1;
                            evidence.add(number + 1, text, secret);
                            break;
                        }
                    }
                }
                Ok(if found == 0 {
                    Verdict::compliant("lines_absent")
                } else {
                    Verdict::violation(
                        explain("line_present", &[("found", json!(found))]),
                        evidence,
                    )
                })
            }
            Kind::Count => {
                let Some(source) = rule.pattern.as_deref() else {
                    return Ok(Verdict::error("rule_malformed"));
                };
                let Some(regex) = self.regex(source).cloned() else {
                    return Ok(Verdict::error("pattern_invalid"));
                };
                let mut found = 0_u64;
                let mut evidence = Evidence::default();
                for (number, text) in lines.iter().enumerate() {
                    self.budget.spend(text)?;
                    if regex.is_match(text) {
                        found += 1;
                        evidence.add(number + 1, text, secret);
                    }
                }
                let low = rule.min.is_some_and(|min| found < u64::from(min));
                let high = rule.max.is_some_and(|max| found > u64::from(max));
                Ok(if low || high {
                    Verdict::violation(
                        explain(
                            "count_out_of_range",
                            &[
                                ("found", json!(found)),
                                ("min", json!(rule.min)),
                                ("max", json!(rule.max)),
                            ],
                        ),
                        evidence,
                    )
                } else {
                    Verdict::compliant("count_in_range")
                })
            }
            Kind::BlockPresent | Kind::BlockAbsent => self.blocks(rule, lines),
            Kind::Fact => Ok(Verdict::error("rule_malformed")),
        }
    }

    /// Blocos que abrem em `open`: por recuo (as linhas seguintes mais recuadas) ou por delimitador.
    fn blocks(&mut self, rule: &Rule, lines: &[&str]) -> Result<Verdict, Stop> {
        let secret = self.is_secret;
        let (Some(open_source), Some(extent)) = (rule.open.as_deref(), rule.extent.as_ref()) else {
            return Ok(Verdict::error("rule_malformed"));
        };
        let Some(open) = self.regex(open_source).cloned() else {
            return Ok(Verdict::error("pattern_invalid"));
        };
        let close = match (extent.by, extent.close.as_deref()) {
            (ExtentBy::Delimiter, Some(source)) => match self.regex(source).cloned() {
                Some(regex) => Some(regex),
                None => return Ok(Verdict::error("pattern_invalid")),
            },
            _ => None,
        };
        // (linha de abertura, fim exclusivo do corpo), em ordem de linha.
        let mut found: Vec<(usize, usize)> = Vec::new();
        for (index, text) in lines.iter().enumerate() {
            self.budget.spend(text)?;
            if !open.is_match(text) {
                continue;
            }
            let mut end = index + 1;
            match &close {
                Some(close) => {
                    let mut closed = false;
                    for (next, candidate) in lines.iter().enumerate().skip(index + 1) {
                        self.budget.spend(candidate)?;
                        if close.is_match(candidate) {
                            end = next;
                            closed = true;
                            break;
                        }
                    }
                    if !closed {
                        return Ok(Verdict::error("block_unterminated"));
                    }
                }
                None => {
                    let base = indent(text);
                    for (next, candidate) in lines.iter().enumerate().skip(index + 1) {
                        self.budget.spend(candidate)?;
                        if candidate.trim().is_empty() {
                            continue;
                        }
                        if indent(candidate) > base {
                            end = next + 1;
                        } else {
                            break;
                        }
                    }
                }
            }
            found.push((index, end));
        }
        if rule.kind == Kind::BlockAbsent {
            if found.is_empty() {
                return Ok(Verdict::compliant("block_absent"));
            }
            let mut evidence = Evidence::default();
            for (open_at, _) in &found {
                evidence.add(open_at + 1, lines[*open_at], secret);
            }
            return Ok(Verdict::violation(
                explain("block_present", &[("found", json!(found.len()))]),
                evidence,
            ));
        }
        if found.is_empty() {
            return Ok(Verdict::violation(
                explain("block_missing", &[]),
                Evidence::default(),
            ));
        }
        let wanted = rule.contains.as_deref().unwrap_or_default();
        let forbidden = rule.forbids.as_deref().unwrap_or_default();
        // Padrao `all`: TODOS os blocos que casam com `open` precisam satisfazer (um bloco limpo nao
        // esconde um sujo, como `vty 0 4` com telnet ao lado de `vty 5 15`); `any` e a escolha explicita.
        let any = rule.quantifier == Some(Quantifier::Any);
        let mut first_failure: Option<Verdict> = None;
        for (open_at, end) in &found {
            let body = &lines[open_at + 1..*end];
            let mut missing = Vec::new();
            for (index, line) in wanted.iter().enumerate() {
                let mut hit = false;
                for text in body {
                    if self.line_hit(line, text)? {
                        hit = true;
                        break;
                    }
                }
                if !hit {
                    missing.push(json!(index));
                }
            }
            let mut evidence = Evidence::default();
            let mut forbidden_found = 0_usize;
            for (offset, text) in body.iter().enumerate() {
                for line in forbidden {
                    if self.line_hit(line, text)? {
                        forbidden_found += 1;
                        evidence.add(open_at + 2 + offset, text, secret);
                        break;
                    }
                }
            }
            if missing.is_empty() && forbidden_found == 0 {
                if any {
                    return Ok(Verdict::compliant("block_present"));
                }
                continue;
            }
            if first_failure.is_none() {
                let at = ("block_line_no", json!(open_at + 1));
                first_failure = Some(if missing.is_empty() {
                    Verdict::violation(
                        explain(
                            "block_line_forbidden",
                            &[at, ("found", json!(forbidden_found))],
                        ),
                        evidence,
                    )
                } else {
                    Verdict::violation(
                        explain(
                            "block_line_missing",
                            &[at, ("indexes", Value::Array(missing))],
                        ),
                        evidence,
                    )
                });
            }
            // `all` (o padrao): um bloco que falha basta para a violacao; nao ha o que somar.
            if !any {
                break;
            }
        }
        // `any`: so chega aqui se nenhum bloco satisfez; `all`: se nenhum falhou, todos satisfizeram.
        Ok(first_failure.unwrap_or_else(|| Verdict::compliant("block_present")))
    }
}

/// `present`/`absent` olham so a chave; os demais operadores leem o valor do fato.
fn reads_value(op: Op) -> bool {
    !matches!(op, Op::Present | Op::Absent)
}

/// Regras que "passam" por falta de linha: com a configuracao vazia nao se sabe (coleta vazia nao e prova).
fn needs_content(rule: &Rule) -> bool {
    match rule.kind {
        Kind::LinesAbsent | Kind::BlockAbsent => true,
        Kind::Count => rule.max.is_some(),
        _ => false,
    }
}

fn indent(line: &str) -> usize {
    line.chars().take_while(|c| matches!(c, ' ' | '\t')).count()
}

fn same_scalar_type(a: &Value, b: &Value) -> bool {
    matches!(
        (a, b),
        (Value::Bool(_), Value::Bool(_))
            | (Value::String(_), Value::String(_))
            | (Value::Number(_), Value::Number(_))
    )
}

fn op_str(op: Op) -> &'static str {
    match op {
        Op::Equals => "equals",
        Op::NotEquals => "not_equals",
        Op::Present => "present",
        Op::Absent => "absent",
        Op::In => "in",
        Op::Matches => "matches",
        Op::Gte => "gte",
        Op::Lte => "lte",
    }
}

fn unavailable(why: Unavailable) -> Verdict {
    match why {
        Unavailable::Missing(name) => {
            Verdict::insufficient("fact_missing", &[("fact", json!(name))])
        }
        Unavailable::Stale(name) => Verdict::insufficient("stale", &[("fact", json!(name))]),
        Unavailable::Type(name) => {
            let mut verdict = Verdict::error("fact_type_mismatch");
            verdict.explanation = explain("fact_type_mismatch", &[("fact", json!(name))]);
            verdict
        }
        Unavailable::Budget => Verdict::error("work_budget_exceeded"),
    }
}

#[cfg(test)]
mod tests;
