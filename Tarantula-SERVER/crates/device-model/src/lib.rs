//! Modelo declarativo de equipamento `tarantula.model/v1` (OND-03, 03-T3; DEC-016/017).
//!
//! Compartilhado pelo SERVER (validacao e publicacao) e pelo AGENT (execucao): o mesmo parse
//! estrito, os mesmos tetos, a mesma compilacao de expressoes regulares.
//!
//! Semantica dos comandos: `send.text` e os `commands` de uma acao sao TEXTO enviado a sessao do
//! equipamento (SSH/Telnet), nunca argumento de processo nem linha de um shell local; nao existe
//! transporte `argv` nesta versao. Por isso metacaracteres como `|` e `>` sao legitimos (`show run
//! | include x`); o que se recusa e o que muda a FRONTEIRA do comando: NUL, quebra de linha, ESC
//! e demais caracteres de controle ou de direcao de texto. A unica interpolacao e `{{nome}}`:
//! credenciais (`username`, `password`, `enable_secret`) nos fluxos e parametros TIPADOS nas
//! acoes. Um transporte futuro que entregue comandos como argv exigira nova versao do esquema com
//! a proibicao de metacaracteres naquele campo.
//!
//! Fluxo de publicacao: `compile` (parse estrito -> validacao da autoria -> heranca -> validacao
//! da forma plana -> bytes canonicos -> SHA-256). Fluxo de consumo: `Published::open`
//! (tamanho -> hash -> parse -> validacao -> conferencia da forma canonica).

mod error;
pub mod limits;
pub mod model;
pub mod pattern;
mod resolve;
pub mod schema;
mod strict;
mod validate;

pub use error::{Issue, ModelError};
pub use model::{Maturity, Model, SCHEMA_ID};
pub use resolve::{Catalog, resolve};
pub use strict::{canonical_bytes, parse_value};
pub use validate::{Form, is_model_id, is_name, is_oid, is_sha256_hex, validate};

use ring::digest::{SHA256, digest};

pub fn sha256(data: &[u8]) -> [u8; 32] {
    let mut out = [0_u8; 32];
    out.copy_from_slice(digest(&SHA256, data).as_ref());
    out
}

pub fn sha256_hex(data: &[u8]) -> String {
    hex(&sha256(data))
}

pub fn hex(bytes: &[u8]) -> String {
    const DIGITS: &[u8; 16] = b"0123456789abcdef";
    let mut out = String::with_capacity(bytes.len() * 2);
    for byte in bytes {
        out.push(char::from(DIGITS[usize::from(byte >> 4)]));
        out.push(char::from(DIGITS[usize::from(byte & 0x0f)]));
    }
    out
}

/// Hexadecimal minusculo de 64 caracteres -> 32 bytes.
pub fn decode_sha256(text: &str) -> Option<[u8; 32]> {
    if !is_sha256_hex(text) {
        return None;
    }
    let mut out = [0_u8; 32];
    for (index, pair) in text.as_bytes().chunks_exact(2).enumerate() {
        let nibble = |b: u8| {
            if b.is_ascii_digit() {
                b - b'0'
            } else {
                b - b'a' + 10
            }
        };
        out[index] = (nibble(pair[0]) << 4) | nibble(pair[1]);
    }
    Some(out)
}

/// Le o JSON (tetos, chave repetida, numero nao inteiro) e a forma tipada, sem validar conteudo.
/// A versao do esquema e conferida ANTES da forma tipada: um modelo de outra versao e recusado
/// como tal, nao como "chave desconhecida".
pub fn parse_model(bytes: &[u8]) -> Result<Model, ModelError> {
    let value = parse_value(bytes)?;
    match value.get("schema").and_then(serde_json::Value::as_str) {
        Some(SCHEMA_ID) => {}
        Some(other) => {
            return Err(ModelError::UnsupportedSchema(
                other.chars().take(64).collect(),
            ));
        }
        None => return Err(ModelError::UnsupportedSchema("<missing>".to_owned())),
    }
    serde_json::from_value(value).map_err(|error| ModelError::Parse(error.to_string()))
}

/// Forma de autoria: leitura estrita + validacao (pode ter `extends`).
pub fn parse_source(bytes: &[u8]) -> Result<Model, ModelError> {
    let model = parse_model(bytes)?;
    validate(&model, Form::Source)?;
    Ok(model)
}

/// Bytes canonicos de um modelo.
pub fn canonical_model(model: &Model) -> Result<Vec<u8>, ModelError> {
    let value =
        serde_json::to_value(model).map_err(|error| ModelError::Parse(error.to_string()))?;
    canonical_bytes(&value)
}

/// Modelo plano, validado, com os bytes canonicos e o hash que o identifica.
#[derive(Clone, PartialEq)]
pub struct Published {
    pub model: Model,
    pub canonical: Vec<u8>,
    pub sha256: [u8; 32],
}

impl std::fmt::Debug for Published {
    fn fmt(&self, formatter: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        write!(
            formatter,
            "Published({} {})",
            self.model.id,
            self.sha256_hex()
        )
    }
}

impl Published {
    /// Valida a forma plana e fixa bytes e hash.
    pub fn from_model(model: Model) -> Result<Self, ModelError> {
        validate(&model, Form::Published)?;
        let canonical = canonical_model(&model)?;
        if canonical.len() > limits::MAX_DOCUMENT_BYTES {
            return Err(ModelError::TooLarge);
        }
        let sha256 = sha256(&canonical);
        Ok(Self {
            model,
            canonical,
            sha256,
        })
    }

    /// Abre bytes ja publicados: o hash precisa ser o esperado e os bytes precisam estar na forma
    /// canonica (um mesmo hash identifica UMA sequencia de bytes).
    pub fn open(canonical: &[u8], expected: &[u8; 32]) -> Result<Self, ModelError> {
        if canonical.len() > limits::MAX_DOCUMENT_BYTES {
            return Err(ModelError::TooLarge);
        }
        if &sha256(canonical) != expected {
            return Err(ModelError::HashMismatch);
        }
        let model = parse_model(canonical)?;
        validate(&model, Form::Published)?;
        if canonical_model(&model)? != canonical {
            return Err(ModelError::NotCanonical);
        }
        Ok(Self {
            model,
            canonical: canonical.to_vec(),
            sha256: *expected,
        })
    }

    pub fn sha256_hex(&self) -> String {
        hex(&self.sha256)
    }
}

/// Autoria -> publicavel: leitura, heranca (`catalog` entrega os modelos-base), validacao plana.
pub fn compile(bytes: &[u8], catalog: Catalog<'_>) -> Result<Published, ModelError> {
    let source = parse_source(bytes)?;
    Published::from_model(resolve(source, catalog)?)
}
