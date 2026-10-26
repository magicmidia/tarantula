//! Redacao de segredos conhecidos pelo modelo (`sanitization`). Semantica congelada aqui: cada
//! regra e aplicada a CADA LINHA do texto normalizado (por isso `^` e `$` do modelo significam
//! inicio e fim de linha), na ordem alfabetica dos nomes, uma depois da outra. Um segredo que
//! atravesse linhas (chave PEM em varias linhas) nao e expressavel; o modelo precisa de uma regra
//! por linha. O texto novo ja foi validado na publicacao (`${N}` com N >= 1 e `$$`).

use std::borrow::Cow;

use regex::Regex;
use tarantula_device_model::{model::Model, pattern};

use super::CollectError;

pub(crate) struct Redactor {
    rules: Vec<(Regex, String)>,
}

impl Redactor {
    pub(crate) fn new(model: &Model) -> Result<Self, CollectError> {
        let mut rules = Vec::with_capacity(model.sanitization.len());
        for rule in model.sanitization.values() {
            let regex =
                pattern::compile(&rule.pattern).map_err(|_| CollectError::PatternRejected)?;
            rules.push((regex, rule.replacement.clone()));
        }
        Ok(Self { rules })
    }

    /// `None` quando o resultado passaria de `max_bytes` (uma substituicao que multiplica o texto
    /// nao pode furar o teto de memoria).
    pub(crate) fn apply(&self, text: &str, max_bytes: usize) -> Option<String> {
        let mut out = String::with_capacity(text.len());
        for line in text.lines() {
            let mut line = Cow::Borrowed(line);
            for (regex, replacement) in &self.rules {
                if let Cow::Owned(changed) = regex.replace_all(&line, replacement.as_str()) {
                    line = Cow::Owned(changed);
                }
            }
            if out.len() + line.len() + 1 > max_bytes {
                return None;
            }
            out.push_str(&line);
            out.push('\n');
        }
        Some(out)
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use tarantula_device_model::model::Redaction;

    fn redactor(rules: &[(&str, &str, &str)]) -> Redactor {
        let mut model: Model = serde_json::from_str(
            r#"{"schema":"tarantula.model/v1","id":"t","identity":{"vendor":"v","platform":"p","family":"f"}}"#,
        )
        .expect("model");
        for (name, pattern, replacement) in rules {
            model.sanitization.insert(
                (*name).to_owned(),
                Redaction {
                    pattern: (*pattern).to_owned(),
                    replacement: (*replacement).to_owned(),
                },
            );
        }
        Redactor::new(&model).expect("redactor")
    }

    #[test]
    fn each_rule_applies_per_line_with_line_anchors() {
        let r = redactor(&[("enable", r"^(enable secret \d+ ).+$", "${1}<redacted>")]);
        let out = r.apply(
            "hostname x\nenable secret 9 TOPSECRET\nxenable secret 9 keep\n",
            1 << 20,
        );
        assert_eq!(
            out.as_deref(),
            Some("hostname x\nenable secret 9 <redacted>\nxenable secret 9 keep\n")
        );
    }

    #[test]
    fn expansion_above_the_ceiling_is_refused() {
        let r = redactor(&[("grow", r"(a)", "${1}${1}${1}${1}")]);
        assert!(r.apply(&"a".repeat(100), 150).is_none());
        assert!(r.apply(&"a".repeat(10), 150).is_some());
    }
}
