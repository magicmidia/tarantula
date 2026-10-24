use std::fmt;

/// Um defeito do modelo: onde (`flows.config.steps[2].until`) e qual regra (`code`, estavel).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Issue {
    pub path: String,
    pub code: &'static str,
}

/// Texto que veio do documento (chave desconhecida, nome de fluxo) e vai a um terminal ou a um
/// log: caracteres de controle e de direcao viram `\u{..}` e o tamanho e limitado, para que um
/// arquivo de modelo nao injete sequencias de escape na tela de quem o valida.
pub(crate) fn printable(text: &str, max_chars: usize) -> String {
    let mut out = String::new();
    for (index, c) in text.chars().enumerate() {
        if index == max_chars {
            out.push_str("...");
            break;
        }
        if crate::validate::is_disguised(c) {
            out.push_str(&format!("\\u{{{:x}}}", u32::from(c)));
        } else {
            out.push(c);
        }
    }
    out
}

impl fmt::Display for Issue {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(formatter, "{}: {}", self.path, self.code)
    }
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum ModelError {
    /// Entrada acima do teto de bytes.
    TooLarge,
    /// Aninhamento JSON acima do teto.
    TooDeep,
    /// Mais nos JSON do que o teto (campos/itens).
    TooManyNodes,
    /// Chave repetida no mesmo objeto: a leitura nao escolhe uma das duas em silencio.
    DuplicateKey,
    /// Numero que nao e inteiro (o modelo nao tem ponto flutuante).
    FloatNotAllowed,
    /// JSON invalido ou forma que nao e a do esquema (chave desconhecida, campo ausente, tipo).
    Parse(String),
    /// `schema` ausente ou diferente de `tarantula.model/v1`.
    UnsupportedSchema(String),
    /// Defeitos de conteudo.
    Invalid(Vec<Issue>),
    /// Heranca com ciclo (a lista e o caminho percorrido).
    InheritanceCycle(Vec<String>),
    /// Cadeia de heranca acima do teto.
    InheritanceTooDeep,
    /// Modelo-base que o catalogo nao conhece.
    MissingParent(String),
    /// Os bytes publicados nao tem o hash esperado.
    HashMismatch,
    /// Os bytes publicados nao estao na forma canonica.
    NotCanonical,
}

impl ModelError {
    /// Erro de leitura com a mensagem do `serde_json` tornada imprimivel e curta.
    pub(crate) fn parse(message: impl fmt::Display) -> Self {
        Self::Parse(printable(&message.to_string(), 300))
    }
}

impl fmt::Display for ModelError {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::TooLarge => formatter.write_str("model document is too large"),
            Self::TooDeep => formatter.write_str("model document is nested too deeply"),
            Self::TooManyNodes => formatter.write_str("model document has too many fields"),
            Self::DuplicateKey => formatter.write_str("model document repeats a key in one object"),
            Self::FloatNotAllowed => {
                formatter.write_str("model document contains a non-integer number")
            }
            Self::Parse(message) => write!(formatter, "model document is malformed: {message}"),
            Self::UnsupportedSchema(found) => {
                write!(
                    formatter,
                    "unsupported model schema {found:?} (expected tarantula.model/v1)"
                )
            }
            Self::Invalid(issues) => {
                formatter.write_str("model is invalid:")?;
                for issue in issues {
                    write!(formatter, "\n  {issue}")?;
                }
                Ok(())
            }
            Self::InheritanceCycle(path) => {
                write!(formatter, "inheritance cycle: {}", path.join(" -> "))
            }
            Self::InheritanceTooDeep => formatter.write_str("inheritance chain is too deep"),
            Self::MissingParent(id) => write!(formatter, "base model {id:?} is not available"),
            Self::HashMismatch => formatter.write_str("model bytes do not match the expected hash"),
            Self::NotCanonical => formatter.write_str("model bytes are not in canonical form"),
        }
    }
}

impl std::error::Error for ModelError {}
