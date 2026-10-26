//! Guarda de sincronismo `artifact.proto` <-> binding gerado (03-T11), como `proto_in_sync` para o
//! canal de controle. O protoc so roda no Linux/Podman (`tools/gen-proto.py`); o selo
//! `GENERATED_ARTIFACT.sha256` guarda o SHA-256 (LF) do `.proto` e do binding que passaram juntos
//! pela regeneracao. Aqui, sem protoc e em qualquer SO, falhamos se um dos dois mudou sozinho.

use std::{fs, path::PathBuf};

use ring::digest::{SHA256, digest};

fn server_file(relative: &str) -> PathBuf {
    PathBuf::from(env!("CARGO_MANIFEST_DIR"))
        .join("../Tarantula-SERVER")
        .join(relative)
}

fn sha256_lf(path: &PathBuf) -> String {
    let bytes = fs::read(path).expect("arquivo do contrato deve existir");
    let mut normalized = Vec::with_capacity(bytes.len());
    let mut iter = bytes.iter().peekable();
    while let Some(&byte) = iter.next() {
        if byte == b'\r' && iter.peek() == Some(&&b'\n') {
            continue;
        }
        normalized.push(byte);
    }
    digest(&SHA256, &normalized)
        .as_ref()
        .iter()
        .map(|byte| format!("{byte:02x}"))
        .collect()
}

fn expected_seal() -> String {
    format!(
        "artifact.proto {}\ntarantula.artifact.v1.rs {}\n",
        sha256_lf(&server_file("protocol/artifact.proto")),
        sha256_lf(&server_file(
            "crates/contracts/src/generated/tarantula.artifact.v1.rs"
        )),
    )
}

#[test]
fn the_artifact_binding_matches_the_seal_written_by_gen_proto() {
    let seal_path = server_file("crates/contracts/src/generated/GENERATED_ARTIFACT.sha256");
    let seal = fs::read_to_string(&seal_path)
        .expect("selo ausente: rode `python -X utf8 tools/gen-proto.py generate`")
        .replace("\r\n", "\n");
    assert_eq!(
        seal,
        expected_seal(),
        "artifact.proto ou o binding mudou sem regenerar: rode `python -X utf8 tools/gen-proto.py generate` (Podman) e versione o resultado"
    );
}

#[test]
fn the_artifact_proto_is_a_channel_of_its_own() {
    // O upload nao pode entrar no stream de controle: `agent_session.proto` nao conhece artefatos.
    let control = fs::read_to_string(server_file("protocol/agent_session.proto")).unwrap();
    assert!(!control.contains("ArtifactService") && !control.contains("UploadBlock"));
    let artifact = fs::read_to_string(server_file("protocol/artifact.proto")).unwrap();
    assert!(artifact.contains("service ArtifactService"));
    assert!(!artifact.contains("service AgentSession"));
}
