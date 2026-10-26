//! Fuzz deterministico (semente fixa, gerador proprio: nenhuma crate nova) do parser de modelo e
//! do canonicalizador. Propriedades: nunca entra em panico; o que for aceito reabre pelo proprio
//! hash e e ponto fixo da forma canonica; a ordem das chaves nunca muda os bytes.

use serde_json::{Map, Value, json};
use tarantula_device_model::{
    ModelError, Published, canonical_bytes, canonical_model, compile, parse_model, parse_value,
};

const EXAMPLE: &str = include_str!("../../../models/examples/cli-minimal.json");

/// SplitMix64: pequeno, sem estado oculto, sequencia fixa para uma semente.
struct Rng(u64);

impl Rng {
    fn next(&mut self) -> u64 {
        self.0 = self.0.wrapping_add(0x9E37_79B9_7F4A_7C15);
        let mut z = self.0;
        z = (z ^ (z >> 30)).wrapping_mul(0xBF58_476D_1CE4_E5B9);
        z = (z ^ (z >> 27)).wrapping_mul(0x94D0_49BB_1331_11EB);
        z ^ (z >> 31)
    }

    fn below(&mut self, bound: usize) -> usize {
        (self.next() % bound as u64) as usize
    }
}

fn mutate(rng: &mut Rng, source: &[u8]) -> Vec<u8> {
    const TOKENS: [&[u8]; 14] = [
        b"{",
        b"}",
        b"[",
        b"]",
        b"\"",
        b",",
        b":",
        b"null",
        b"-1",
        b"1.5",
        b"\\",
        b"\\u0000",
        b"\"x\":1,",
        b"1e400",
    ];
    let mut bytes = source.to_vec();
    for _ in 0..1 + rng.below(4) {
        if bytes.is_empty() {
            break;
        }
        let at = rng.below(bytes.len());
        match rng.below(5) {
            0 => bytes[at] ^= 1 << rng.below(8),
            1 => bytes[at] = rng.next() as u8,
            2 => {
                let end = (at + 1 + rng.below(16)).min(bytes.len());
                bytes.drain(at..end);
            }
            3 => {
                let end = (at + 1 + rng.below(16)).min(bytes.len());
                let copy = bytes[at..end].to_vec();
                bytes.splice(at..at, copy);
            }
            _ => {
                let token = TOKENS[rng.below(TOKENS.len())];
                bytes.splice(at..at, token.iter().copied());
            }
        }
    }
    bytes
}

#[test]
fn mutated_documents_never_panic_and_whatever_is_accepted_is_a_canonical_fixed_point() {
    let canonical = compile(EXAMPLE.as_bytes(), &|_| None)
        .expect("example")
        .canonical;
    let mut rng = Rng(0x5EED_0001);
    let (mut accepted, mut refused) = (0, 0);
    for round in 0..4000 {
        let source: &[u8] = if round % 2 == 0 {
            EXAMPLE.as_bytes()
        } else {
            &canonical
        };
        let input = mutate(&mut rng, source);
        match compile(&input, &|_| None) {
            Ok(published) => {
                accepted += 1;
                let reopened = Published::open(&published.canonical, &published.sha256)
                    .expect("accepted models reopen by their own hash");
                assert_eq!(reopened.model, published.model);
                let again = canonical_model(&parse_model(&published.canonical).expect("parses"))
                    .expect("canonical");
                assert_eq!(
                    again, published.canonical,
                    "canonical form is a fixed point"
                );
            }
            Err(error) => {
                refused += 1;
                // Mensagem sempre formavel (nunca panica ao formatar).
                let _ = error.to_string();
            }
        }
    }
    assert!(
        refused > 1000,
        "mutations should usually be refused ({refused})"
    );
    assert!(
        accepted > 10,
        "some benign mutations should survive ({accepted})"
    );
}

#[test]
fn every_truncation_of_a_valid_document_is_refused() {
    let bytes = EXAMPLE.trim_end().as_bytes();
    for length in 0..bytes.len() {
        assert!(
            parse_value(&bytes[..length]).is_err(),
            "prefix of {length} bytes parsed"
        );
    }
    assert!(parse_value(bytes).is_ok());
}

#[test]
fn random_bytes_never_panic() {
    let mut rng = Rng(0x5EED_0002);
    for _ in 0..3000 {
        let length = rng.below(300);
        let noise: Vec<u8> = (0..length).map(|_| rng.next() as u8).collect();
        let _ = compile(&noise, &|_| None);
        let _ = parse_value(&noise);
    }
}

fn random_text(rng: &mut Rng) -> String {
    const POOL: [char; 14] = [
        'a', 'Z', '0', '"', '\\', '\n', '\t', '\0', '/', 'é', 'ç', '日', '😀', '\u{7f}',
    ];
    (0..rng.below(8))
        .map(|_| POOL[rng.below(POOL.len())])
        .collect()
}

fn random_value(rng: &mut Rng, depth: usize) -> Value {
    let kinds = if depth >= 4 { 4 } else { 6 };
    match rng.below(kinds) {
        0 => Value::Null,
        1 => Value::Bool(rng.below(2) == 0),
        2 => match rng.below(4) {
            0 => json!(i64::MIN),
            1 => json!(u64::MAX),
            2 => json!(rng.next() as i64),
            _ => json!(rng.below(1000)),
        },
        3 => Value::String(random_text(rng)),
        4 => Value::Array(
            (0..rng.below(4))
                .map(|_| random_value(rng, depth + 1))
                .collect(),
        ),
        _ => {
            let mut object = Map::new();
            for _ in 0..rng.below(5) {
                object.insert(random_text(rng), random_value(rng, depth + 1));
            }
            Value::Object(object)
        }
    }
}

/// O mesmo valor com as chaves reinseridas em ordem inversa em todos os niveis.
fn reversed(value: &Value) -> Value {
    match value {
        Value::Object(object) => {
            let mut entries: Vec<(&String, &Value)> = object.iter().collect();
            entries.reverse();
            Value::Object(
                entries
                    .into_iter()
                    .map(|(k, v)| (k.clone(), reversed(v)))
                    .collect(),
            )
        }
        Value::Array(items) => Value::Array(items.iter().map(reversed).collect()),
        other => other.clone(),
    }
}

#[test]
fn the_canonicalizer_round_trips_is_idempotent_and_ignores_key_order() {
    let mut rng = Rng(0x5EED_0003);
    for _ in 0..3000 {
        let value = random_value(&mut rng, 0);
        let canonical = canonical_bytes(&value).expect("integers only");
        assert!(String::from_utf8(canonical.clone()).is_ok());
        let back = parse_value(&canonical).expect("canonical bytes are valid strict JSON");
        assert_eq!(back, value, "round trip");
        assert_eq!(
            canonical_bytes(&back).expect("again"),
            canonical,
            "idempotent"
        );
        assert_eq!(
            canonical_bytes(&reversed(&value)).expect("reversed"),
            canonical,
            "key order"
        );
    }
}

#[test]
fn the_canonicalizer_refuses_floats_and_runaway_nesting() {
    assert_eq!(
        canonical_bytes(&json!(1.5)).unwrap_err(),
        ModelError::FloatNotAllowed
    );
    assert_eq!(
        canonical_bytes(&json!({"a": [1, 2.5]})).unwrap_err(),
        ModelError::FloatNotAllowed
    );
    let mut deep = json!(1);
    for _ in 0..200 {
        deep = json!([deep]);
    }
    assert_eq!(canonical_bytes(&deep).unwrap_err(), ModelError::TooDeep);
}
