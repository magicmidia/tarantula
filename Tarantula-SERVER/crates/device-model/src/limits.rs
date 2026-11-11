//! Tetos do esquema `tarantula.model/v1`. Documentados em `docs/arquitetura/CONTRATO-OND-03.md`;
//! mudar um valor aqui muda o contrato.

/// Bytes do documento lido (autoria ou publicado).
pub const MAX_DOCUMENT_BYTES: usize = 256 * 1024;
/// Aninhamento maximo de objetos/listas (o modelo real usa 6).
pub const MAX_DEPTH: usize = 10;
/// Valores JSON no documento todo (campos, itens, textos).
pub const MAX_NODES: usize = 20_000;
/// Expressoes regulares compiladas por modelo (todas as listas somadas).
pub const MAX_REGEXES: usize = 128;
pub const MAX_EXTENDS: usize = 4;
/// Profundidade da cadeia de heranca (o modelo-base direto conta 1).
pub const MAX_INHERITANCE_DEPTH: usize = 4;

pub const MAX_FLOWS: usize = 32;
pub const MAX_STEPS_PER_FLOW: usize = 64;
pub const MAX_SESSION_INIT_STEPS: usize = 32;
pub const MAX_FACTS: usize = 128;
pub const MAX_ACTIONS: usize = 32;
pub const MAX_PARAMS_PER_ACTION: usize = 16;
pub const MAX_COMMANDS_PER_ACTION: usize = 32;
pub const MAX_PRECONDITIONS: usize = 16;
pub const MAX_ERROR_PATTERNS: usize = 16;
pub const MAX_REDACTIONS: usize = 64;
pub const MAX_VOLATILE_LINES: usize = 64;
pub const MAX_FIXTURES: usize = 64;
pub const MAX_MATURITY_ENTRIES: usize = 64;
pub const MAX_FIRMWARE_RANGES: usize = 16;
pub const MAX_DETECTION_PER_LIST: usize = 16;
pub const MAX_TRANSPORTS: usize = 4;
pub const MAX_PATH_PREFIXES: usize = 16;
pub const MAX_ENUM_VALUES: usize = 32;

pub const MAX_PATTERN_BYTES: usize = 512;
/// Tamanho do programa compilado de UMA expressao (o `regex` recusa acima disto).
pub const REGEX_SIZE_LIMIT: usize = 128 * 1024;
/// Cache do DFA preguicoso de UMA expressao em execucao.
pub const REGEX_DFA_SIZE_LIMIT: usize = 256 * 1024;
pub const REGEX_NEST_LIMIT: u32 = 16;

pub const MAX_COMMAND_CHARS: usize = 512;
pub const MAX_TEXT_CHARS: usize = 120;
pub const MAX_NAME_CHARS: usize = 48;
pub const MAX_MODEL_ID_CHARS: usize = 63;
pub const MAX_REPLACEMENT_CHARS: usize = 64;
pub const MAX_PATH_CHARS: usize = 256;
pub const MAX_PARAM_VALUE_CHARS: u16 = 256;

/// Tetos que os limites do proprio modelo nao podem ultrapassar.
pub const CEILING_BYTES: u32 = 64 * 1024 * 1024;
pub const CEILING_LINES: u32 = 2_000_000;
pub const CEILING_DURATION_MS: u32 = 3_600_000;
pub const CEILING_STEP_TIMEOUT_MS: u32 = 300_000;
pub const MIN_TIMEOUT_MS: u32 = 100;
pub const CEILING_PAGES: u32 = 10_000;
pub const CEILING_SNMP_ROWS: u32 = 1_000_000;
