//! Tipos do esquema `tarantula.model/v1`. Toda estrutura recusa chave desconhecida
//! (`deny_unknown_fields`): um modelo escrito para outra versao do esquema nunca e lido pela metade.
//! Campos opcionais ausentes e vazios tem a mesma forma canonica (ver `canonical`).

use std::collections::BTreeMap;

use serde::{Deserialize, Serialize};

pub const SCHEMA_ID: &str = "tarantula.model/v1";

#[derive(Serialize, Deserialize, Debug, Clone, PartialEq)]
#[serde(deny_unknown_fields)]
pub struct Model {
    pub schema: String,
    pub id: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub title: Option<String>,
    /// Identificadores de modelos-base. So existe na forma de AUTORIA; a publicacao a resolve
    /// (`resolve`) e a forma publicada sempre a deixa vazia.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub extends: Vec<String>,
    pub identity: Identity,
    #[serde(default, skip_serializing_if = "Detection::is_empty")]
    pub detection: Detection,
    /// Transportes preferidos; a ordem da lista e a ordem de preferencia.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub transports: Vec<Transport>,
    /// Passos de login/enable/paginacao executados em toda sessao de linha de comando.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub session_init: Vec<Step>,
    #[serde(default, skip_serializing_if = "BTreeMap::is_empty")]
    pub flows: BTreeMap<String, Flow>,
    #[serde(default, skip_serializing_if = "BTreeMap::is_empty")]
    pub facts: BTreeMap<String, Fact>,
    #[serde(default, skip_serializing_if = "Normalization::is_empty")]
    pub normalization: Normalization,
    /// Regras de redacao por nome; uma regra herdada pode ser sobrescrita, nunca removida.
    #[serde(default, skip_serializing_if = "BTreeMap::is_empty")]
    pub sanitization: BTreeMap<String, Redaction>,
    /// Acoes tipadas: apenas declaradas nesta versao (a execucao e da OND-04).
    #[serde(default, skip_serializing_if = "BTreeMap::is_empty")]
    pub actions: BTreeMap<String, Action>,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub capabilities: Vec<Capability>,
    #[serde(default, skip_serializing_if = "Limits::is_empty")]
    pub limits: Limits,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub fixtures: Vec<FixtureRef>,
    /// Maturidade declarada por entrada (`<transporte>` ou `<transporte>/<capacidade>`). Os estados
    /// `validated_*` nao podem ser declarados no documento: so o registro os concede, com evidencia.
    #[serde(default, skip_serializing_if = "BTreeMap::is_empty")]
    pub maturity: BTreeMap<String, Maturity>,
    /// Proveniencia da heranca, gravada pela resolucao. O autor nao pode fornece-la.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub resolved: Option<Resolved>,
}

#[derive(Serialize, Deserialize, Debug, Clone, PartialEq)]
#[serde(deny_unknown_fields)]
pub struct Identity {
    pub vendor: String,
    pub platform: String,
    pub family: String,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub firmware: Vec<FirmwareRange>,
}

/// Faixa de firmware afirmada pelo autor (texto opaco ate existir uma ordem de versoes por
/// fabricante); pelo menos um limite.
#[derive(Serialize, Deserialize, Debug, Clone, PartialEq)]
#[serde(deny_unknown_fields)]
pub struct FirmwareRange {
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub min: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub max: Option<String>,
}

#[derive(Serialize, Deserialize, Debug, Clone, Default, PartialEq)]
#[serde(deny_unknown_fields)]
pub struct Detection {
    /// Expressoes regulares sobre o banner.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub banner: Vec<String>,
    /// Expressoes regulares sobre o prompt.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub prompt: Vec<String>,
    /// Prefixos de `sysObjectID` (OID numerico com pontos).
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub sys_object_id: Vec<String>,
    /// Expressoes regulares sobre `sysDescr`.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub sys_descr: Vec<String>,
}

impl Detection {
    pub fn is_empty(&self) -> bool {
        self.banner.is_empty()
            && self.prompt.is_empty()
            && self.sys_object_id.is_empty()
            && self.sys_descr.is_empty()
    }
}

#[derive(Serialize, Deserialize, Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash)]
#[serde(rename_all = "snake_case")]
pub enum TransportKind {
    Ssh,
    Telnet,
    Rest,
    Snmp,
}

impl TransportKind {
    pub const ALL: [&'static str; 4] = ["ssh", "telnet", "rest", "snmp"];
    pub const VARIANTS: [Self; 4] = [Self::Ssh, Self::Telnet, Self::Rest, Self::Snmp];

    pub fn as_str(self) -> &'static str {
        Self::ALL[self as usize]
    }

    pub fn parse(text: &str) -> Option<Self> {
        Self::VARIANTS
            .into_iter()
            .find(|kind| kind.as_str() == text)
    }

    /// Transportes de sessao de texto (`send`/`expect`/`capture`).
    pub fn is_session(self) -> bool {
        matches!(self, Self::Ssh | Self::Telnet)
    }
}

#[derive(Serialize, Deserialize, Debug, Clone, Copy, PartialEq, Eq)]
pub enum SnmpVersion {
    #[serde(rename = "v2c")]
    V2c,
    #[serde(rename = "v3")]
    V3,
}

impl SnmpVersion {
    pub const ALL: [&'static str; 2] = ["v2c", "v3"];
}

#[derive(Serialize, Deserialize, Debug, Clone, PartialEq)]
#[serde(deny_unknown_fields)]
pub struct Transport {
    pub kind: TransportKind,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub port: Option<u16>,
    /// So `rest`: prefixos de caminho que a coleta pode pedir (obrigatorio e nao vazio).
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub allowed_path_prefixes: Vec<String>,
    /// So `snmp`: versoes aceitas (obrigatorio e nao vazio).
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub snmp_versions: Vec<SnmpVersion>,
}

#[derive(Serialize, Deserialize, Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord)]
pub enum Capability {
    #[serde(rename = "config.collect")]
    ConfigCollect,
    #[serde(rename = "facts.collect")]
    FactsCollect,
    #[serde(rename = "status.probe")]
    StatusProbe,
    #[serde(rename = "interfaces.collect")]
    InterfacesCollect,
    #[serde(rename = "neighbors.collect")]
    NeighborsCollect,
    #[serde(rename = "config.restore")]
    ConfigRestore,
}

impl Capability {
    pub const ALL: [&'static str; 6] = [
        "config.collect",
        "facts.collect",
        "status.probe",
        "interfaces.collect",
        "neighbors.collect",
        "config.restore",
    ];

    pub const VARIANTS: [Self; 6] = [
        Self::ConfigCollect,
        Self::FactsCollect,
        Self::StatusProbe,
        Self::InterfacesCollect,
        Self::NeighborsCollect,
        Self::ConfigRestore,
    ];

    pub fn as_str(self) -> &'static str {
        Self::ALL[self as usize]
    }

    pub fn parse(text: &str) -> Option<Self> {
        Self::VARIANTS
            .into_iter()
            .find(|kind| kind.as_str() == text)
    }
}

#[derive(Serialize, Deserialize, Debug, Clone, PartialEq)]
#[serde(deny_unknown_fields)]
pub struct Flow {
    pub transport: TransportKind,
    pub capability: Capability,
    pub steps: Vec<Step>,
}

#[derive(Serialize, Deserialize, Debug, Clone, PartialEq)]
#[serde(deny_unknown_fields)]
pub struct Paginate {
    /// Marcador de "mais" na saida (por exemplo `--More--`), expressao regular.
    pub pattern: String,
    /// Tecla enviada para continuar.
    pub send: String,
    pub max_pages: u32,
}

#[derive(Serialize, Deserialize, Debug, Clone, PartialEq)]
#[serde(tag = "op", rename_all = "snake_case", deny_unknown_fields)]
pub enum Step {
    /// Texto enviado a SESSAO DO EQUIPAMENTO (nunca a um shell local) seguido de fim de linha.
    Send {
        text: String,
        #[serde(default, skip_serializing_if = "std::ops::Not::not")]
        secret: bool,
    },
    Expect {
        pattern: String,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        timeout_ms: Option<u32>,
    },
    /// Le ate `until`, guardando a saida em `name`.
    Capture {
        name: String,
        until: String,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        max_bytes: Option<u32>,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        max_lines: Option<u32>,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        timeout_ms: Option<u32>,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        paginate: Option<Paginate>,
    },
    /// GET HTTPS em `path` (sempre GET na coleta); a resposta fica em `capture`.
    Request {
        path: String,
        capture: String,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        max_bytes: Option<u32>,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        timeout_ms: Option<u32>,
    },
    SnmpGet {
        oid: String,
        capture: String,
    },
    SnmpWalk {
        oid: String,
        capture: String,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        max_rows: Option<u32>,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        max_bytes: Option<u32>,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        timeout_ms: Option<u32>,
    },
}

#[derive(Serialize, Deserialize, Debug, Clone, PartialEq)]
#[serde(deny_unknown_fields)]
pub struct Fact {
    /// `<fluxo>.<captura>`.
    pub from: String,
    pub extract: Extract,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub description: Option<String>,
}

#[derive(Serialize, Deserialize, Debug, Clone, PartialEq)]
#[serde(tag = "by", rename_all = "snake_case", deny_unknown_fields)]
pub enum Extract {
    /// Primeiro grupo `group` da primeira correspondencia (captura de sessao de texto).
    Regex { pattern: String, group: u8 },
    /// RFC 6901 sobre a resposta REST.
    JsonPointer { pointer: String },
    /// Valor do OID exato dentro da captura SNMP.
    Oid { oid: String },
}

#[derive(Serialize, Deserialize, Debug, Clone, Default, PartialEq)]
#[serde(deny_unknown_fields)]
pub struct Normalization {
    /// Linhas cuja correspondencia e ocultada na representacao normalizada (relogios, contadores).
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub volatile_lines: Vec<String>,
}

impl Normalization {
    pub fn is_empty(&self) -> bool {
        self.volatile_lines.is_empty()
    }
}

#[derive(Serialize, Deserialize, Debug, Clone, PartialEq)]
#[serde(deny_unknown_fields)]
pub struct Redaction {
    pub pattern: String,
    /// Texto de substituicao: `${N}` (N >= 1) repete um grupo, `$$` e um cifrao literal; `${0}` (o
    /// trecho inteiro) e recusado, porque devolveria o segredo.
    pub replacement: String,
}

#[derive(Serialize, Deserialize, Debug, Clone, PartialEq)]
#[serde(deny_unknown_fields)]
pub struct Action {
    pub transport: TransportKind,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub description: Option<String>,
    #[serde(default, skip_serializing_if = "BTreeMap::is_empty")]
    pub params: BTreeMap<String, Param>,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub preconditions: Vec<Precondition>,
    /// Comandos com `{{parametro}}`; cada parametro declarado e validado antes de interpolar.
    pub commands: Vec<String>,
    /// Escrita (04-T6, Pergunta 6): expressoes que, no texto de resposta de UM comando, mostram que
    /// o equipamento o RECUSOU. Sem elas a acao so e declarada e nao pode ser escrita (falha fechada:
    /// nao ha como distinguir "aplicado" de "recusado"). Aditivo: ausente nao e serializado.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub error_patterns: Vec<String>,
    /// Escrita: o prompt (fim de linha) em que cada comando da acao termina, por exemplo o do modo de
    /// configuracao. Vem junto de `error_patterns`.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub prompt: Option<String>,
}

impl Action {
    /// A acao pode ser escrita pelo AGENT: sessao de texto, com `error_patterns` e `prompt`. E a unica
    /// regra de "gravavel" (o SERVER a le para a previa; o AGENT a confere de novo no modelo assinado).
    pub fn is_writable(&self) -> bool {
        self.transport.is_session() && !self.error_patterns.is_empty() && self.prompt.is_some()
    }
}

#[derive(Serialize, Deserialize, Debug, Clone, PartialEq)]
#[serde(tag = "type", rename_all = "snake_case", deny_unknown_fields)]
pub enum Param {
    /// `pattern` ancorado (`^...$`) e que nao aceita quebra de linha.
    String {
        pattern: String,
        max_len: u16,
    },
    Integer {
        min: i64,
        max: i64,
    },
    Enum {
        values: Vec<String>,
    },
    /// Struct vazio (e nao variante unitaria): serde nao aplica `deny_unknown_fields` a variantes
    /// unitarias de enum com etiqueta interna.
    Boolean {},
}

impl Param {
    /// Unica porta para interpolar um valor num comando de acao (OND-04): o valor so entra se
    /// `accepts` devolver `true`. Recusa SEMPRE caracteres de controle, de direcao, invisiveis
    /// (`is_disguised`) e, para texto, mais de `max_len` caracteres; o padrao precisa casar o valor
    /// INTEIRO (`\A(?:padrao)\z`). Nao confia na validacao do modelo: um padrao invalido nao
    /// aceita nada. Compila o padrao a cada chamada (valores de parametro sao poucos e curtos).
    pub fn accepts(&self, value: &str) -> bool {
        if value.chars().any(crate::validate::is_disguised) {
            return false;
        }
        match self {
            Self::String { pattern, max_len } => {
                let length = value.chars().count();
                (1..=usize::from(*max_len)).contains(&length)
                    && crate::pattern::whole(pattern).is_ok_and(|regex| regex.is_match(value))
            }
            Self::Integer { min, max } => {
                let digits = value.strip_prefix('-').unwrap_or(value);
                let canonical = !digits.is_empty()
                    && digits.bytes().all(|b| b.is_ascii_digit())
                    && (digits.len() == 1 || !digits.starts_with('0'))
                    && value != "-0";
                canonical
                    && value
                        .parse::<i64>()
                        .is_ok_and(|number| (*min..=*max).contains(&number))
            }
            Self::Enum { values } => values.iter().any(|allowed| allowed == value),
            Self::Boolean {} => value == "true" || value == "false",
        }
    }
}

#[derive(Serialize, Deserialize, Debug, Clone, Copy, PartialEq, Eq)]
#[serde(rename_all = "snake_case")]
pub enum PreconditionOp {
    Equals,
    NotEquals,
    Present,
}

impl PreconditionOp {
    pub const ALL: [&'static str; 3] = ["equals", "not_equals", "present"];
}

#[derive(Serialize, Deserialize, Debug, Clone, PartialEq)]
#[serde(deny_unknown_fields)]
pub struct Precondition {
    pub fact: String,
    pub op: PreconditionOp,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub value: Option<String>,
}

/// Limites globais do modelo; ausente = padrao documentado (`Limits::effective`).
#[derive(Serialize, Deserialize, Debug, Clone, Default, PartialEq)]
#[serde(deny_unknown_fields)]
pub struct Limits {
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub max_bytes: Option<u32>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub max_lines: Option<u32>,
    /// Duracao total de um fluxo.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub max_duration_ms: Option<u32>,
    /// Espera maxima de um passo sem `timeout_ms` proprio.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub step_timeout_ms: Option<u32>,
}

pub const DEFAULT_MAX_BYTES: u32 = 8 * 1024 * 1024;
pub const DEFAULT_MAX_LINES: u32 = 200_000;
pub const DEFAULT_MAX_DURATION_MS: u32 = 120_000;
pub const DEFAULT_STEP_TIMEOUT_MS: u32 = 15_000;

/// Limites com os padroes aplicados.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct EffectiveLimits {
    pub max_bytes: u32,
    pub max_lines: u32,
    pub max_duration_ms: u32,
    pub step_timeout_ms: u32,
}

impl Limits {
    pub fn is_empty(&self) -> bool {
        *self == Self::default()
    }

    pub fn effective(&self) -> EffectiveLimits {
        EffectiveLimits {
            max_bytes: self.max_bytes.unwrap_or(DEFAULT_MAX_BYTES),
            max_lines: self.max_lines.unwrap_or(DEFAULT_MAX_LINES),
            max_duration_ms: self.max_duration_ms.unwrap_or(DEFAULT_MAX_DURATION_MS),
            step_timeout_ms: self.step_timeout_ms.unwrap_or(DEFAULT_STEP_TIMEOUT_MS),
        }
    }
}

#[derive(Serialize, Deserialize, Debug, Clone, PartialEq)]
#[serde(deny_unknown_fields)]
pub struct FixtureRef {
    pub id: String,
    /// SHA-256 (64 hexadecimais minusculos) do conteudo da fixture sanitizada.
    pub sha256: String,
}

#[derive(Serialize, Deserialize, Debug, Clone, Copy, PartialEq, Eq)]
#[serde(rename_all = "snake_case")]
pub enum Maturity {
    Required,
    InDevelopment,
    ValidatedSimulator,
    ValidatedDevice,
    KnownFailure,
    NotApplicable,
}

impl Maturity {
    pub const ALL: [&'static str; 6] = [
        "required",
        "in_development",
        "validated_simulator",
        "validated_device",
        "known_failure",
        "not_applicable",
    ];

    pub fn as_str(self) -> &'static str {
        Self::ALL[self as usize]
    }

    /// Estados que so uma evidencia anexada no registro concede.
    pub fn needs_evidence(self) -> bool {
        matches!(
            self,
            Self::ValidatedSimulator | Self::ValidatedDevice | Self::KnownFailure
        )
    }
}

#[derive(Serialize, Deserialize, Debug, Clone, PartialEq)]
#[serde(deny_unknown_fields)]
pub struct Resolved {
    pub from: Vec<ResolvedParent>,
    pub depth: u8,
}

#[derive(Serialize, Deserialize, Debug, Clone, PartialEq)]
#[serde(deny_unknown_fields)]
pub struct ResolvedParent {
    pub id: String,
    pub sha256: String,
}
