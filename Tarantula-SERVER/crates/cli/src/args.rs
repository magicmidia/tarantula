//! Os argumentos de uma chamada ja montados (`Args`), a resposta ja lida (`Out`) e as conversoes que o despacho
//! gerado usa. Sem regra de negocio: so forma.

use serde::{Serialize, de::DeserializeOwned};
use serde_json::Value;
use tarantula_api_client::{Accepted, Download, Revision, Versioned};

pub use crate::error::CliError;

/// Os parametros de consulta, por nome de campo (`asset_id`), ja como texto.
#[derive(Clone, Debug, Default)]
pub struct Query(Vec<(String, String)>);

impl Query {
    pub fn set(&mut self, name: &str, value: String) {
        self.0.retain(|(key, _)| key != name);
        self.0.push((name.to_owned(), value));
    }

    pub fn get(&self, name: &str) -> Option<&str> {
        self.0
            .iter()
            .find(|(key, _)| key == name)
            .map(|(_, value)| value.as_str())
    }

    pub fn s(&self, name: &str) -> Result<Option<String>, CliError> {
        Ok(self.get(name).map(str::to_owned))
    }

    pub fn i(&self, name: &str) -> Result<Option<i64>, CliError> {
        self.get(name)
            .map(|text| {
                text.parse::<i64>().map_err(|_| {
                    CliError::Input(format!("--{} deve ser um número inteiro", flag(name)))
                })
            })
            .transpose()
    }

    pub fn b(&self, name: &str) -> Result<Option<bool>, CliError> {
        self.get(name)
            .map(|text| match text {
                "true" => Ok(true),
                "false" => Ok(false),
                _ => Err(CliError::Input(format!(
                    "--{} deve ser true ou false",
                    flag(name)
                ))),
            })
            .transpose()
    }

    pub fn r(&self, name: &str) -> Result<String, CliError> {
        self.get(name)
            .map(str::to_owned)
            .ok_or_else(|| CliError::Usage(format!("falta --{}", flag(name))))
    }
}

/// O nome do `--flag` de um campo: `asset_id` vira `asset-id`.
pub fn flag(field: &str) -> String {
    field.replace('_', "-")
}

pub trait FromQuery: Sized {
    fn from_query(query: &Query) -> Result<Self, CliError>;
}

/// Tudo o que o despacho precisa para chamar uma operacao.
#[derive(Clone, Debug, Default)]
pub struct Args {
    pub org: Option<String>,
    /// Os identificadores de caminho depois da organizacao, na ordem da rota.
    pub path: Vec<String>,
    pub query: Query,
    pub rev: Option<Revision>,
    pub body: Option<Value>,
    pub csv: Option<Vec<u8>>,
}

impl Args {
    pub fn org(&self) -> Result<&str, CliError> {
        self.org.as_deref().ok_or_else(|| {
            CliError::Usage(
                "informe a organização: --organization ORG (ID ou nome) ou configure o perfil"
                    .into(),
            )
        })
    }

    /// A tabela garante a quantidade; um indice a mais vira texto vazio, que o `api-client` recusa por forma.
    pub fn p(&self, index: usize) -> &str {
        self.path.get(index).map_or("", String::as_str)
    }

    pub fn rev(&self) -> Result<&Revision, CliError> {
        self.rev.as_ref().ok_or_else(|| {
            CliError::Usage(
                "falta --if-match REVISÃO (a revisão lida com o `get` do recurso)".into(),
            )
        })
    }

    pub fn query<Q: FromQuery>(&self) -> Result<Q, CliError> {
        Q::from_query(&self.query)
    }

    /// O corpo JSON tipado. A mensagem de erro do `serde` pode citar o valor recebido (um segredo, por exemplo):
    /// o texto entre aspas e apagado.
    pub fn body<B: DeserializeOwned>(&self) -> Result<B, CliError> {
        let value = self
            .body
            .clone()
            .unwrap_or_else(|| Value::Object(Default::default()));
        serde_json::from_value(value).map_err(|error| {
            CliError::Input(format!(
                "corpo inválido para esta operação: {}",
                redact(&error.to_string())
            ))
        })
    }

    pub fn csv(&self) -> Result<&[u8], CliError> {
        self.csv.as_deref().ok_or_else(|| {
            CliError::Usage("falta --data-file ARQUIVO.csv (ou - para a entrada padrão)".into())
        })
    }
}

/// Apaga o que estiver entre aspas e limita o texto.
pub fn redact(message: &str) -> String {
    let mut out = String::new();
    let mut quoted = false;
    for c in message.chars() {
        match (c, quoted) {
            ('"', false) => {
                quoted = true;
                out.push_str("\"…\"");
            }
            ('"', true) => quoted = false,
            (_, true) => {}
            (c, false) => out.push(c),
        }
    }
    out.chars().take(200).collect()
}

pub enum Out {
    Value(Value),
    Versioned(Value, String),
    Accepted(Value, Option<String>),
    Empty,
    Download(Download),
}

impl Out {
    /// Troca o JSON re-serializado do modelo tipado pelo corpo que o SERVER mandou (regra 8: `data` e o corpo do
    /// SERVER, com os `null` e os membros que o modelo nao conhece). Sem corpo capturado, nada muda.
    pub fn with_raw(self, raw: Option<Value>) -> Self {
        let Some(raw) = raw else { return self };
        match self {
            Out::Value(_) => Out::Value(raw),
            Out::Versioned(_, etag) => Out::Versioned(raw, etag),
            Out::Accepted(_, location) => Out::Accepted(raw, location),
            other => other,
        }
    }
}

fn to_value<T: Serialize>(value: T) -> Result<Value, CliError> {
    serde_json::to_value(value)
        .map_err(|_| CliError::Internal("a resposta não pôde ser convertida em JSON".into()))
}

pub fn val<T: Serialize>(value: T) -> Result<Out, CliError> {
    Ok(Out::Value(to_value(value)?))
}

pub fn ver<T: Serialize>(versioned: Versioned<T>) -> Result<Out, CliError> {
    Ok(Out::Versioned(
        to_value(versioned.value)?,
        versioned.etag.to_string(),
    ))
}

pub fn acc<T: Serialize>(accepted: Accepted<T>) -> Result<Out, CliError> {
    Ok(Out::Accepted(
        to_value(accepted.receipt)?,
        accepted.location,
    ))
}

pub fn dl(download: Download) -> Result<Out, CliError> {
    Ok(Out::Download(download))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn a_body_error_never_repeats_the_value_it_choked_on() {
        let args = Args {
            body: Some(serde_json::json!({"name": 7})),
            ..Args::default()
        };
        let error = args
            .body::<tarantula_api_client::models::SiteInput>()
            .unwrap_err();
        let text = error.report().title;
        assert!(text.contains("corpo inválido"), "{text}");
        let hostile = redact(r#"invalid type: string "hunter2-secret", expected u8"#);
        assert!(!hostile.contains("hunter2"), "{hostile}");
        assert!(hostile.contains("expected u8"));
    }
}
