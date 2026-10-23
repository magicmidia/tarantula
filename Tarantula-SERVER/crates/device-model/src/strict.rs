//! Leitura estrita de JSON e forma canonica.
//!
//! A leitura monta um `serde_json::Value` em UMA passada, com teto de bytes (feito por quem chama),
//! de aninhamento e de nos, recusando chave repetida e numero nao inteiro. Chave repetida e recusada
//! porque `BTreeMap`/`Value` ficariam com a ULTIMA: quem revisa o arquivo veria uma regra de
//! redacao e o AGENT aplicaria outra.
//!
//! Forma canonica: UTF-8 sem BOM, sem espacos, chaves de cada objeto em ordem de bytes UTF-8 (as
//! chaves do modelo sao ASCII), somente inteiros. O mesmo modelo gera sempre os mesmos bytes.

use std::cell::Cell;

use serde::de::{self, DeserializeSeed, MapAccess, SeqAccess, Visitor};
use serde_json::{Map, Value};

use crate::{ModelError, limits};

const LIMIT_DEPTH: &str = "model-limit:depth";
const LIMIT_NODES: &str = "model-limit:nodes";
const LIMIT_DUPLICATE: &str = "model-limit:duplicate-key";
const LIMIT_FLOAT: &str = "model-limit:float";

struct Seed<'a> {
    depth: usize,
    nodes: &'a Cell<usize>,
}

impl Seed<'_> {
    fn child(&self) -> Seed<'_> {
        Seed {
            depth: self.depth + 1,
            nodes: self.nodes,
        }
    }
}

impl<'de> DeserializeSeed<'de> for Seed<'_> {
    type Value = Value;

    fn deserialize<D: de::Deserializer<'de>>(self, deserializer: D) -> Result<Value, D::Error> {
        let nodes = self.nodes.get() + 1;
        self.nodes.set(nodes);
        if nodes > limits::MAX_NODES {
            return Err(de::Error::custom(LIMIT_NODES));
        }
        deserializer.deserialize_any(self)
    }
}

impl<'de> Visitor<'de> for Seed<'_> {
    type Value = Value;

    fn expecting(&self, formatter: &mut std::fmt::Formatter) -> std::fmt::Result {
        formatter.write_str("a JSON value")
    }

    fn visit_bool<E: de::Error>(self, value: bool) -> Result<Value, E> {
        Ok(Value::Bool(value))
    }

    fn visit_i64<E: de::Error>(self, value: i64) -> Result<Value, E> {
        Ok(Value::from(value))
    }

    fn visit_u64<E: de::Error>(self, value: u64) -> Result<Value, E> {
        Ok(Value::from(value))
    }

    fn visit_f64<E: de::Error>(self, _: f64) -> Result<Value, E> {
        Err(E::custom(LIMIT_FLOAT))
    }

    fn visit_str<E: de::Error>(self, value: &str) -> Result<Value, E> {
        Ok(Value::String(value.to_owned()))
    }

    fn visit_string<E: de::Error>(self, value: String) -> Result<Value, E> {
        Ok(Value::String(value))
    }

    fn visit_unit<E: de::Error>(self) -> Result<Value, E> {
        Ok(Value::Null)
    }

    fn visit_seq<A: SeqAccess<'de>>(self, mut seq: A) -> Result<Value, A::Error> {
        if self.depth > limits::MAX_DEPTH {
            return Err(de::Error::custom(LIMIT_DEPTH));
        }
        let mut items = Vec::new();
        while let Some(item) = seq.next_element_seed(self.child())? {
            items.push(item);
        }
        Ok(Value::Array(items))
    }

    fn visit_map<A: MapAccess<'de>>(self, mut map: A) -> Result<Value, A::Error> {
        if self.depth > limits::MAX_DEPTH {
            return Err(de::Error::custom(LIMIT_DEPTH));
        }
        let mut object = Map::new();
        while let Some(key) = map.next_key::<String>()? {
            if object.contains_key(&key) {
                return Err(de::Error::custom(LIMIT_DUPLICATE));
            }
            let value = map.next_value_seed(self.child())?;
            object.insert(key, value);
        }
        Ok(Value::Object(object))
    }
}

fn classify(error: serde_json::Error) -> ModelError {
    let message = error.to_string();
    if message.contains(LIMIT_DEPTH) || message.contains("recursion limit") {
        ModelError::TooDeep
    } else if message.contains(LIMIT_NODES) {
        ModelError::TooManyNodes
    } else if message.contains(LIMIT_DUPLICATE) {
        ModelError::DuplicateKey
    } else if message.contains(LIMIT_FLOAT) {
        ModelError::FloatNotAllowed
    } else {
        ModelError::Parse(message)
    }
}

/// JSON -> `Value` com todos os tetos. Rejeita BOM e texto depois do documento.
pub fn parse_value(bytes: &[u8]) -> Result<Value, ModelError> {
    if bytes.len() > limits::MAX_DOCUMENT_BYTES {
        return Err(ModelError::TooLarge);
    }
    let nodes = Cell::new(0);
    let mut deserializer = serde_json::Deserializer::from_slice(bytes);
    let value = Seed {
        depth: 1,
        nodes: &nodes,
    }
    .deserialize(&mut deserializer)
    .map_err(classify)?;
    deserializer.end().map_err(classify)?;
    Ok(value)
}

/// Bytes canonicos de um `Value` (so inteiros; ver o topo do modulo).
pub fn canonical_bytes(value: &Value) -> Result<Vec<u8>, ModelError> {
    let mut out = Vec::new();
    write(value, &mut out, 0)?;
    Ok(out)
}

fn write(value: &Value, out: &mut Vec<u8>, depth: usize) -> Result<(), ModelError> {
    // Teto proprio: a funcao e publica e nao pode estourar a pilha com um Value montado a mao.
    if depth > 2 * limits::MAX_DEPTH {
        return Err(ModelError::TooDeep);
    }
    match value {
        Value::Null => out.extend_from_slice(b"null"),
        Value::Bool(true) => out.extend_from_slice(b"true"),
        Value::Bool(false) => out.extend_from_slice(b"false"),
        Value::Number(number) => {
            if number.is_f64() {
                return Err(ModelError::FloatNotAllowed);
            }
            out.extend_from_slice(number.to_string().as_bytes());
        }
        Value::String(text) => {
            serde_json::to_writer(&mut *out, text)
                .map_err(|error| ModelError::Parse(error.to_string()))?;
        }
        Value::Array(items) => {
            out.push(b'[');
            for (index, item) in items.iter().enumerate() {
                if index > 0 {
                    out.push(b',');
                }
                write(item, out, depth + 1)?;
            }
            out.push(b']');
        }
        Value::Object(object) => {
            let mut entries: Vec<(&String, &Value)> = object.iter().collect();
            entries.sort_by(|left, right| left.0.as_bytes().cmp(right.0.as_bytes()));
            out.push(b'{');
            for (index, (key, item)) in entries.into_iter().enumerate() {
                if index > 0 {
                    out.push(b',');
                }
                serde_json::to_writer(&mut *out, key)
                    .map_err(|error| ModelError::Parse(error.to_string()))?;
                out.push(b':');
                write(item, out, depth + 1)?;
            }
            out.push(b'}');
        }
    }
    Ok(())
}
