//! Extracao de fatos (`facts` do modelo) do texto SANITIZADO de uma captura: um fato nunca carrega
//! o que a redacao removeu. Cada fato vira um texto curto de uma linha; o que nao cabe (ausente,
//! acima de `MAX_FACT_VALUE_CHARS`, com controle ou caractere invisivel) fica de fora e o nome vai
//! para `missing_facts`. Regex: por linha (mesma semantica da redacao), primeira linha que casa.
//! `oid`: linhas `<oid> = <valor>` (formato provisorio que os transportes SNMP, 03-T7/T8, devem
//! produzir). `json_pointer`: RFC 6901 sobre a captura inteira, valor escalar.

use regex::Regex;
use serde_json::Value;
use tarantula_device_model::{model::Extract, pattern};

use super::CollectError;

pub const MAX_FACT_VALUE_CHARS: usize = 256;

pub(crate) enum Extractor {
    Regex { regex: Regex, group: usize },
    JsonPointer(String),
    Oid(String),
}

impl Extractor {
    pub(crate) fn new(extract: &Extract) -> Result<Self, CollectError> {
        Ok(match extract {
            Extract::Regex { pattern, group } => Self::Regex {
                regex: pattern::compile(pattern).map_err(|_| CollectError::PatternRejected)?,
                group: usize::from(*group),
            },
            Extract::JsonPointer { pointer } => Self::JsonPointer(pointer.clone()),
            Extract::Oid { oid } => Self::Oid(oid.clone()),
        })
    }

    /// `None` = nao encontrado ou valor inaceitavel.
    pub(crate) fn extract(&self, source: &str) -> Option<String> {
        let found = match self {
            Self::Regex { regex, group } => source.lines().find_map(|line| {
                regex
                    .captures(line)
                    .and_then(|captures| captures.get(*group))
                    .map(|value| value.as_str().to_owned())
            }),
            Self::Oid(oid) => source.lines().find_map(|line| {
                let (name, value) = line.split_once(" = ")?;
                (name.trim() == oid).then(|| value.to_owned())
            }),
            Self::JsonPointer(pointer) => {
                let document: Value = serde_json::from_str(source).ok()?;
                match document.pointer(pointer)? {
                    Value::String(text) => Some(text.clone()),
                    Value::Number(number) => Some(number.to_string()),
                    Value::Bool(flag) => Some(flag.to_string()),
                    _ => None,
                }
            }
        };
        found.and_then(accept)
    }
}

fn accept(value: String) -> Option<String> {
    let value = value.trim();
    let acceptable = !value.is_empty()
        && value.chars().count() <= MAX_FACT_VALUE_CHARS
        && !value.chars().any(super::normalize::is_hidden);
    acceptable.then(|| value.to_owned())
}

#[cfg(test)]
mod tests {
    use super::*;

    fn regex(pattern: &str, group: u8) -> Extractor {
        Extractor::new(&Extract::Regex {
            pattern: pattern.to_owned(),
            group,
        })
        .expect("extractor")
    }

    #[test]
    fn regex_takes_the_first_matching_line_and_group() {
        let e = regex(r"^Version (\S+)", 1);
        assert_eq!(
            e.extract("x\nVersion 1.2\nVersion 9\n").as_deref(),
            Some("1.2")
        );
        assert_eq!(e.extract("nothing\n"), None);
    }

    #[test]
    fn values_with_control_characters_or_excess_length_are_dropped() {
        assert_eq!(regex(r"v=(.*)", 1).extract("v=a\u{1b}b"), None);
        assert_eq!(regex(r"v=(.*)", 1).extract("v=a\u{202e}b"), None);
        let long = format!("v={}", "x".repeat(MAX_FACT_VALUE_CHARS + 1));
        assert_eq!(regex(r"v=(.*)", 1).extract(&long), None);
        let ok = format!("v={}", "x".repeat(MAX_FACT_VALUE_CHARS));
        assert_eq!(
            regex(r"v=(.*)", 1).extract(&ok).map(|v| v.len()),
            Some(MAX_FACT_VALUE_CHARS)
        );
        assert_eq!(regex(r"v=(.*)", 1).extract("v=   \n"), None);
    }

    #[test]
    fn oid_and_json_pointer_read_exact_keys_only() {
        let oid = Extractor::new(&Extract::Oid {
            oid: "1.3.6.1.2.1.1.5.0".to_owned(),
        })
        .expect("oid");
        assert_eq!(
            oid.extract("1.3.6.1.2.1.1.5.00 = wrong\n1.3.6.1.2.1.1.5.0 = SW1\n")
                .as_deref(),
            Some("SW1")
        );
        let json = Extractor::new(&Extract::JsonPointer {
            pointer: "/a/b".to_owned(),
        })
        .expect("ptr");
        assert_eq!(json.extract(r#"{"a":{"b":42}}"#).as_deref(), Some("42"));
        assert_eq!(json.extract(r#"{"a":{"b":{"c":1}}}"#), None);
        assert_eq!(json.extract("not json"), None);
    }
}
