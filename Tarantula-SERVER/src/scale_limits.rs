//! Limites de escala do SERVER (07-T8b, DEC-015): os valores que ficavam fixos em código e que a carga de 07-T8
//! mostrou serem os que decidem quantos AGENTs uma instalação aguenta, lidos do ambiente `TARANTULA_*` como as demais
//! configurações.
//!
//! Sem variável, o valor é EXATAMENTE o de antes (`Default`; um teste o fixa): configurar é decisão do operador, e
//! nenhum padrão aqui é capacidade medida. Presente e inválido (não numérico, zero ou acima do teto de sanidade) impede a
//! subida, como as outras variáveis; o teto é PROTEÇÃO escolhida (07-T16: a porta de inscrição não tem mTLS; o do pool é o
//! `max_connections` do PostgreSQL), nunca capacidade medida nem limite de produto (ver `RANGES`). Um valor que já estava
//! configurado acima do teto novo deixa de subir. A mensagem de erro cita a variável e a faixa, nunca o valor lido.

use std::{error::Error, fmt, time::Duration};

use crate::agent_enroll_http::{ConnectionLimits, EnrollLimits};

/// Conexões máximas do pool de runtime (padrão 32).
pub const DB_POOL_MAX: &str = "TARANTULA_DB_POOL_MAX";
/// Espera máxima por uma conexão livre do pool, em segundos (padrão 3).
pub const DB_ACQUIRE_TIMEOUT: &str = "TARANTULA_DB_ACQUIRE_TIMEOUT_SECONDS";
/// Inscrições por janela, no total (padrão 600).
pub const ENROLL_RATE_GLOBAL: &str = "TARANTULA_ENROLL_RATE_GLOBAL";
/// Inscrições por janela por endereço de origem (padrão 10).
pub const ENROLL_RATE_PER_ADDRESS: &str = "TARANTULA_ENROLL_RATE_PER_ADDRESS";
/// Janela dos dois limites acima, em segundos (padrão 60).
pub const ENROLL_RATE_WINDOW: &str = "TARANTULA_ENROLL_RATE_WINDOW_SECONDS";
/// Endereços de origem acompanhados ao mesmo tempo (padrão: o maior entre 4096 e o limite global).
pub const ENROLL_MAX_TRACKED: &str = "TARANTULA_ENROLL_MAX_TRACKED_ADDRESSES";
/// Conexões simultâneas no listener de inscrição (padrão 256).
pub const ENROLL_MAX_CONNECTIONS: &str = "TARANTULA_ENROLL_MAX_CONNECTIONS";
/// Conexões simultâneas por endereço de origem no listener de inscrição (padrão 8).
pub const ENROLL_MAX_CONNECTIONS_PER_ADDRESS: &str = "TARANTULA_ENROLL_MAX_CONNECTIONS_PER_ADDRESS";

/// Padrão e faixa (inclusive) de cada variável. Os tetos são PROTEÇÃO escolhida (07-T16), não capacidade medida nem
/// limite de produto (DEC-015): `max_connections` do PostgreSQL vai até 262 143; prazo do pool acima de 30 s nunca
/// devolveria erro útil a um AGENT (a sessão do AGENT corta em 30 s); inscrições por janela acima de 100 000 e conexões
/// de inscrição acima de 65 535 (uma conexão por porta de origem; também o limite de descritores de um processo comum)
/// passam do que a porta sem mTLS deve admitir; a tabela de origens acima de 1 000 000 é memória sem ganho. Os limites por
/// origem seguem os tetos dos totais (ficam sempre ≤ total, ver `from_lookup`). A janela mínima é 1 s.
const RANGES: [(&str, u64, u64); 8] = [
    (DB_POOL_MAX, 1, 262_143),
    (DB_ACQUIRE_TIMEOUT, 1, 30),
    (ENROLL_RATE_GLOBAL, 1, 100_000),
    (ENROLL_RATE_PER_ADDRESS, 1, 100_000),
    (ENROLL_RATE_WINDOW, 1, 86_400),
    (ENROLL_MAX_TRACKED, 1, 1_000_000),
    (ENROLL_MAX_CONNECTIONS, 1, 65_535),
    (ENROLL_MAX_CONNECTIONS_PER_ADDRESS, 1, 65_535),
];

/// Padrão do pool de runtime de `serve` (era o literal de `main.rs`).
pub const DEFAULT_POOL_MAX: u32 = 32;
/// Padrão da espera por conexão do pool (era o literal de `runtime_guard`).
pub const DEFAULT_ACQUIRE_TIMEOUT: Duration = Duration::from_secs(3);

/// Uma variável fora da faixa, ou incoerente com outra (`exceeds`). Nunca carrega o valor lido.
#[derive(Debug, Eq, PartialEq)]
pub struct LimitError {
    pub variable: &'static str,
    pub min: u64,
    pub max: u64,
    /// A variável que `variable` não pode superar (limite por origem acima do total).
    pub exceeds: Option<&'static str>,
}

impl fmt::Display for LimitError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self.exceeds {
            Some(total) => write!(f, "{} must not exceed {total}", self.variable),
            None => write!(
                f,
                "{} must be an integer between {} and {}",
                self.variable, self.min, self.max
            ),
        }
    }
}

impl Error for LimitError {}

#[derive(Clone, Copy, Debug)]
pub struct ScaleLimits {
    pub pool_max: u32,
    pub acquire_timeout: Duration,
    pub enroll_rate: EnrollLimits,
    pub enroll_connections: ConnectionLimits,
}

impl Default for ScaleLimits {
    fn default() -> Self {
        Self {
            pool_max: DEFAULT_POOL_MAX,
            acquire_timeout: DEFAULT_ACQUIRE_TIMEOUT,
            enroll_rate: EnrollLimits::default(),
            enroll_connections: ConnectionLimits::default(),
        }
    }
}

impl ScaleLimits {
    pub fn from_env() -> Result<Self, LimitError> {
        Self::from_lookup(|name| std::env::var(name).ok())
    }

    /// Lê as oito variáveis (as ausentes ficam no padrão) e recusa a primeira inválida. Os campos que as variáveis não
    /// tocam (prazos do handshake e da conexão de inscrição) mantêm o padrão.
    pub fn from_lookup(get: impl Fn(&str) -> Option<String>) -> Result<Self, LimitError> {
        let read = |name: &'static str| -> Result<Option<u64>, LimitError> {
            let Some(text) = get(name) else {
                return Ok(None);
            };
            let &(_, min, max) = RANGES
                .iter()
                .find(|(variable, ..)| *variable == name)
                .ok_or(LimitError {
                    variable: name,
                    min: 0,
                    max: 0,
                    exceeds: None,
                })?;
            text.trim()
                .parse::<u64>()
                .ok()
                .filter(|value| (min..=max).contains(value))
                .map(Some)
                .ok_or(LimitError {
                    variable: name,
                    min,
                    max,
                    exceeds: None,
                })
        };
        let mut limits = Self::default();
        // As conversões não falham: cada faixa cabe no tipo do campo (o maior teto de um `u32` é 262 143, o do pool).
        if let Some(value) = read(DB_POOL_MAX)? {
            limits.pool_max = u32::try_from(value).unwrap_or(DEFAULT_POOL_MAX);
        }
        if let Some(value) = read(DB_ACQUIRE_TIMEOUT)? {
            limits.acquire_timeout = Duration::from_secs(value);
        }
        if let Some(value) = read(ENROLL_RATE_GLOBAL)? {
            limits.enroll_rate.global = u32::try_from(value).unwrap_or(limits.enroll_rate.global);
            // O mapa de origens precisa caber o que o limite global admite numa janela, ou ele passa a ser o limite.
            limits.enroll_rate.max_tracked_addresses = limits
                .enroll_rate
                .max_tracked_addresses
                .max(usize::try_from(value).unwrap_or(0));
        }
        if let Some(value) = read(ENROLL_RATE_PER_ADDRESS)? {
            limits.enroll_rate.per_address =
                u32::try_from(value).unwrap_or(limits.enroll_rate.per_address);
        }
        if let Some(value) = read(ENROLL_RATE_WINDOW)? {
            limits.enroll_rate.window = Duration::from_secs(value);
        }
        if let Some(value) = read(ENROLL_MAX_TRACKED)? {
            limits.enroll_rate.max_tracked_addresses =
                usize::try_from(value).unwrap_or(limits.enroll_rate.max_tracked_addresses);
        }
        if let Some(value) = read(ENROLL_MAX_CONNECTIONS)? {
            limits.enroll_connections.max_total =
                usize::try_from(value).unwrap_or(limits.enroll_connections.max_total);
        }
        if let Some(value) = read(ENROLL_MAX_CONNECTIONS_PER_ADDRESS)? {
            limits.enroll_connections.per_address =
                usize::try_from(value).unwrap_or(limits.enroll_connections.per_address);
        }
        // Um limite por origem acima do total nunca seria atingido: configuração incoerente, recusada. Os tetos de `RANGES`
        // protegem a porta; não são capacidade (DEC-015).
        let incoherent = |variable, exceeds| LimitError {
            variable,
            min: 0,
            max: 0,
            exceeds: Some(exceeds),
        };
        if limits.enroll_rate.per_address > limits.enroll_rate.global {
            return Err(incoherent(ENROLL_RATE_PER_ADDRESS, ENROLL_RATE_GLOBAL));
        }
        if limits.enroll_connections.per_address > limits.enroll_connections.max_total {
            return Err(incoherent(
                ENROLL_MAX_CONNECTIONS_PER_ADDRESS,
                ENROLL_MAX_CONNECTIONS,
            ));
        }
        Ok(limits)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn with(vars: &[(&str, &str)]) -> Result<ScaleLimits, LimitError> {
        let owned: Vec<(String, String)> = vars
            .iter()
            .map(|(k, v)| ((*k).to_owned(), (*v).to_owned()))
            .collect();
        ScaleLimits::from_lookup(|name| {
            owned
                .iter()
                .find(|(k, _)| k == name)
                .map(|(_, v)| v.clone())
        })
    }

    #[test]
    fn without_variables_every_limit_is_the_value_that_was_fixed_in_code() {
        let limits = with(&[]).unwrap();
        assert_eq!(limits.pool_max, 32);
        assert_eq!(limits.acquire_timeout, Duration::from_secs(3));
        assert_eq!(limits.enroll_rate.global, 600);
        assert_eq!(limits.enroll_rate.per_address, 10);
        assert_eq!(limits.enroll_rate.window, Duration::from_secs(60));
        assert_eq!(limits.enroll_rate.max_tracked_addresses, 4096);
        assert_eq!(limits.enroll_connections.max_total, 256);
        assert_eq!(limits.enroll_connections.per_address, 8);
        assert_eq!(limits.enroll_connections.handshake, Duration::from_secs(10));
        assert_eq!(limits.enroll_connections.total, Duration::from_secs(30));
    }

    #[test]
    fn each_variable_reaches_its_own_field_and_only_it() {
        let limits = with(&[
            (DB_POOL_MAX, "128"),
            (DB_ACQUIRE_TIMEOUT, "20"),
            (ENROLL_RATE_GLOBAL, "6000"),
            (ENROLL_RATE_PER_ADDRESS, "50"),
            (ENROLL_RATE_WINDOW, "30"),
            (ENROLL_MAX_TRACKED, "9000"),
            (ENROLL_MAX_CONNECTIONS, "1024"),
            (ENROLL_MAX_CONNECTIONS_PER_ADDRESS, "16"),
        ])
        .unwrap();
        assert_eq!(limits.pool_max, 128);
        assert_eq!(limits.acquire_timeout, Duration::from_secs(20));
        assert_eq!(limits.enroll_rate.global, 6000);
        assert_eq!(limits.enroll_rate.per_address, 50);
        assert_eq!(limits.enroll_rate.window, Duration::from_secs(30));
        assert_eq!(limits.enroll_rate.max_tracked_addresses, 9000);
        assert_eq!(limits.enroll_connections.max_total, 1024);
        assert_eq!(limits.enroll_connections.per_address, 16);
        // O que nenhuma variável toca fica no padrão.
        assert_eq!(limits.enroll_connections.handshake, Duration::from_secs(10));
        assert_eq!(limits.enroll_connections.total, Duration::from_secs(30));
    }

    #[test]
    fn a_raised_global_enroll_limit_raises_the_tracking_map_unless_that_is_set() {
        let raised = with(&[(ENROLL_RATE_GLOBAL, "20000")]).unwrap();
        assert_eq!(raised.enroll_rate.max_tracked_addresses, 20_000);
        let lowered = with(&[(ENROLL_RATE_GLOBAL, "100")]).unwrap();
        assert_eq!(lowered.enroll_rate.max_tracked_addresses, 4096);
        let explicit = with(&[(ENROLL_RATE_GLOBAL, "20000"), (ENROLL_MAX_TRACKED, "512")]).unwrap();
        assert_eq!(explicit.enroll_rate.max_tracked_addresses, 512);
    }

    #[test]
    fn every_variable_refuses_zero_text_and_the_absurd_and_accepts_both_ends() {
        for (name, min, max) in RANGES {
            for bad in [
                "0".to_owned(),
                "abc".to_owned(),
                "-1".to_owned(),
                String::new(),
                "1.5".to_owned(),
                (max + 1).to_string(),
                u64::MAX.to_string(),
                "99999999999999999999999".to_owned(),
            ] {
                let error = with(&[(name, &bad)]).unwrap_err();
                assert_eq!(
                    error,
                    LimitError {
                        variable: name,
                        min,
                        max,
                        exceeds: None
                    },
                    "{name}={bad}"
                );
            }
            // O limite por origem não pode superar o total: nas pontas, o parceiro acompanha.
            for value in [min.to_string(), max.to_string()] {
                let mut vars = vec![(name, value.clone())];
                match name {
                    ENROLL_RATE_GLOBAL => vars.push((ENROLL_RATE_PER_ADDRESS, "1".to_owned())),
                    ENROLL_RATE_PER_ADDRESS => vars.push((ENROLL_RATE_GLOBAL, value.clone())),
                    ENROLL_MAX_CONNECTIONS => {
                        vars.push((ENROLL_MAX_CONNECTIONS_PER_ADDRESS, "1".to_owned()))
                    }
                    ENROLL_MAX_CONNECTIONS_PER_ADDRESS => {
                        vars.push((ENROLL_MAX_CONNECTIONS, value.clone()))
                    }
                    _ => {}
                }
                let vars: Vec<(&str, &str)> = vars.iter().map(|(k, v)| (*k, v.as_str())).collect();
                assert!(with(&vars).is_ok(), "{name}={value}");
            }
        }
    }

    #[test]
    fn the_protection_ceilings_are_the_documented_ones_and_one_above_is_refused() {
        // Valores literais de propósito (07-T16): mexer num teto sem mexer na documentação quebra aqui.
        for (name, ceiling, partner) in [
            (ENROLL_RATE_GLOBAL, 100_000_u64, None),
            (ENROLL_MAX_CONNECTIONS, 65_535, None),
            (ENROLL_MAX_TRACKED, 1_000_000, None),
            (
                ENROLL_RATE_PER_ADDRESS,
                100_000,
                Some((ENROLL_RATE_GLOBAL, "100000")),
            ),
            (
                ENROLL_MAX_CONNECTIONS_PER_ADDRESS,
                65_535,
                Some((ENROLL_MAX_CONNECTIONS, "65535")),
            ),
        ] {
            let at = ceiling.to_string();
            let mut ok = vec![(name, at.as_str())];
            ok.extend(partner);
            assert!(with(&ok).is_ok(), "{name}={ceiling}");
            let above = (ceiling + 1).to_string();
            let mut bad = vec![(name, above.as_str())];
            bad.extend(partner);
            let error = with(&bad).unwrap_err();
            assert_eq!(error.variable, name, "{name}={}", ceiling + 1);
            assert_eq!(error.max, ceiling);
        }
        // A janela mínima é de 1 s: zero é recusado, 1 passa.
        assert!(with(&[(ENROLL_RATE_WINDOW, "1")]).is_ok());
        assert_eq!(with(&[(ENROLL_RATE_WINDOW, "0")]).unwrap_err().min, 1);
        // Os tetos de proteção também valem sem o parceiro: o antigo 1 000 000 de taxa já não passa.
        assert!(with(&[(ENROLL_RATE_GLOBAL, "1000000")]).is_err());
    }

    #[test]
    fn the_error_names_the_variable_and_the_range_but_never_the_value() {
        let error = with(&[(DB_POOL_MAX, "secret-looking-value-77")]).unwrap_err();
        let text = error.to_string();
        assert!(text.contains(DB_POOL_MAX) && text.contains("262143"));
        assert!(!text.contains("secret-looking-value-77"));
    }

    #[test]
    fn a_per_origin_limit_above_its_total_is_refused_and_equal_is_accepted() {
        // Padrões: 10 por origem e 600 no total; 8 por origem e 256 conexões.
        let rate = with(&[(ENROLL_RATE_GLOBAL, "5")]).unwrap_err();
        assert_eq!(rate.variable, ENROLL_RATE_PER_ADDRESS);
        assert_eq!(rate.exceeds, Some(ENROLL_RATE_GLOBAL));
        let connections = with(&[(ENROLL_MAX_CONNECTIONS, "4")]).unwrap_err();
        assert_eq!(connections.variable, ENROLL_MAX_CONNECTIONS_PER_ADDRESS);
        assert_eq!(connections.exceeds, Some(ENROLL_MAX_CONNECTIONS));
        let text = rate.to_string();
        assert!(text.contains(ENROLL_RATE_PER_ADDRESS) && text.contains(ENROLL_RATE_GLOBAL));
        assert!(!text.contains('5'), "{text}");
        // Controle positivo: igual passa, e subir os dois juntos passa.
        assert!(with(&[(ENROLL_RATE_GLOBAL, "10")]).is_ok());
        assert!(with(&[(ENROLL_MAX_CONNECTIONS, "8")]).is_ok());
        assert!(with(&[(ENROLL_RATE_GLOBAL, "50"), (ENROLL_RATE_PER_ADDRESS, "50")]).is_ok());
        assert!(with(&[(ENROLL_RATE_PER_ADDRESS, "601")]).is_err());
    }

    #[test]
    fn the_first_invalid_variable_stops_the_read_even_if_others_are_fine() {
        let error = with(&[(DB_POOL_MAX, "64"), (ENROLL_RATE_WINDOW, "0")]).unwrap_err();
        assert_eq!(error.variable, ENROLL_RATE_WINDOW);
    }
}
