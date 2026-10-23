//! Guarda de sincronismo `.proto` <-> binding gerado (02-T8).
//!
//! O protoc so roda no Linux/Podman (`tools/gen-proto.py`). Esse script grava
//! em `GENERATED.sha256` o SHA-256 (LF) do `.proto` e do binding que passaram
//! juntos pela regeneracao. Aqui, sem protoc e em qualquer SO, falhamos se
//! alguem editou um dos dois sem regenerar (inclusive edicao manual do binding).

use std::{fs, path::PathBuf};

use ring::digest::{SHA256, digest};

fn server_file(relative: &str) -> PathBuf {
    PathBuf::from(env!("CARGO_MANIFEST_DIR"))
        .join("../Tarantula-SERVER")
        .join(relative)
}

fn sha256_lf(path: &PathBuf) -> String {
    let bytes = fs::read(path).expect("arquivo do contrato deve existir");
    let normalized: Vec<u8> = {
        let mut out = Vec::with_capacity(bytes.len());
        let mut iter = bytes.iter().peekable();
        while let Some(&byte) = iter.next() {
            if byte == b'\r' && iter.peek() == Some(&&b'\n') {
                continue;
            }
            out.push(byte);
        }
        out
    };
    digest(&SHA256, &normalized)
        .as_ref()
        .iter()
        .map(|byte| format!("{byte:02x}"))
        .collect()
}

fn expected_seal() -> String {
    format!(
        "agent_session.proto {}\ntarantula.agent.v1.rs {}\n",
        sha256_lf(&server_file("protocol/agent_session.proto")),
        sha256_lf(&server_file(
            "crates/contracts/src/generated/tarantula.agent.v1.rs"
        )),
    )
}

#[test]
fn generated_binding_matches_the_seal_written_by_gen_proto() {
    let seal_path = server_file("crates/contracts/src/generated/GENERATED.sha256");
    let seal = fs::read_to_string(&seal_path)
        .expect("selo ausente: rode `python -X utf8 tools/gen-proto.py generate`")
        .replace("\r\n", "\n");
    assert_eq!(
        seal,
        expected_seal(),
        ".proto ou binding mudou sem regenerar: rode `python -X utf8 tools/gen-proto.py generate` (Podman) e versione o resultado"
    );
}
