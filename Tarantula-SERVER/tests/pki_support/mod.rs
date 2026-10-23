//! Apoio dos testes da PKI do AGENT (02-T9): hierarquia em diretorios temporarios e um CSR
//! com a mesma estrutura que `Tarantula-AGENT/src/csr.rs` emite.
#![allow(dead_code)]

use std::path::PathBuf;

use ring::{
    rand::SystemRandom,
    signature::{ECDSA_P256_SHA256_ASN1_SIGNING, EcdsaKeyPair, KeyPair},
};
use tarantula_server::pki::{
    PkiAuthority,
    authority::{DEFAULT_LEAF_VALIDITY_SECONDS, INTERMEDIATE_CSR_FILE, ROOT_CERT_FILE},
    cli, pem_encode,
};

pub const PKI_KEY: [u8; 32] = [0x5a; 32];
pub const PASSWORD: &str = "correct horse battery staple";

pub fn now() -> i64 {
    cli::unix_now()
}

pub fn new_key() -> EcdsaKeyPair {
    let pkcs8 = EcdsaKeyPair::generate_pkcs8(&ECDSA_P256_SHA256_ASN1_SIGNING, &SystemRandom::new())
        .unwrap();
    EcdsaKeyPair::from_pkcs8(
        &ECDSA_P256_SHA256_ASN1_SIGNING,
        pkcs8.as_ref(),
        &SystemRandom::new(),
    )
    .unwrap()
}

fn der(tag: u8, parts: &[&[u8]]) -> Vec<u8> {
    let length: usize = parts.iter().map(|part| part.len()).sum();
    let mut out = vec![tag];
    match length {
        0..=127 => out.push(length as u8),
        128..=255 => out.extend_from_slice(&[0x81, length as u8]),
        _ => out.extend_from_slice(&[0x82, (length >> 8) as u8, length as u8]),
    }
    for part in parts {
        out.extend_from_slice(part);
    }
    out
}

const SPKI_PREFIX: [u8; 26] = [
    0x30, 0x59, 0x30, 0x13, 0x06, 0x07, 0x2a, 0x86, 0x48, 0xce, 0x3d, 0x02, 0x01, 0x06, 0x08, 0x2a,
    0x86, 0x48, 0xce, 0x3d, 0x03, 0x01, 0x07, 0x03, 0x42, 0x00,
];
const ECDSA_SHA256: [u8; 12] = [
    0x30, 0x0a, 0x06, 0x08, 0x2a, 0x86, 0x48, 0xce, 0x3d, 0x04, 0x03, 0x02,
];

/// Mesma estrutura de `Tarantula-AGENT/src/csr.rs::build_csr_der`.
pub fn csr_der(key: &EcdsaKeyPair, common_name: &str) -> Vec<u8> {
    csr_der_signed_by(key, key, common_name)
}

/// CSR com a chave publica de `key` mas assinado por `signer` (sem prova de posse se diferentes).
pub fn csr_der_signed_by(key: &EcdsaKeyPair, signer: &EcdsaKeyPair, common_name: &str) -> Vec<u8> {
    let attribute = der(
        0x30,
        &[
            &[0x06, 0x03, 0x55, 0x04, 0x03],
            &der(0x0c, &[common_name.as_bytes()]),
        ],
    );
    let subject = der(0x30, &[&der(0x31, &[&attribute])]);
    let mut spki = SPKI_PREFIX.to_vec();
    spki.extend_from_slice(key.public_key().as_ref());
    let info = der(0x30, &[&[0x02, 0x01, 0x00], &subject, &spki, &[0xa0, 0x00]]);
    let signature = signer.sign(&SystemRandom::new(), &info).unwrap();
    let mut bits = vec![0x00];
    bits.extend_from_slice(signature.as_ref());
    der(0x30, &[&info, &ECDSA_SHA256, &der(0x03, &[&bits])])
}

pub fn csr_pem(der: &[u8]) -> String {
    pem_encode("CERTIFICATE REQUEST", der)
}

pub struct Hierarchy {
    pub root_dir: tempfile::TempDir,
    pub server_dir: tempfile::TempDir,
    pub authority: PkiAuthority,
}

impl Hierarchy {
    pub fn root_cert_path(&self) -> PathBuf {
        self.root_dir.path().join(ROOT_CERT_FILE)
    }
}

/// Raiz offline + intermediaria importada no diretorio do SERVER, pelo caminho real da CLI.
pub fn hierarchy_at(intermediate_days: i64, now: i64) -> Hierarchy {
    let root_dir = tempfile::tempdir().unwrap();
    let server_dir = tempfile::tempdir().unwrap();
    cli::init_root(root_dir.path(), PASSWORD, now).unwrap();
    cli::init_intermediate(server_dir.path(), &PKI_KEY).unwrap();
    let signed = server_dir.path().join("signed.pem");
    cli::sign_intermediate(
        root_dir.path(),
        PASSWORD,
        &server_dir.path().join(INTERMEDIATE_CSR_FILE),
        &signed,
        intermediate_days,
        now,
    )
    .unwrap();
    cli::import_intermediate(
        server_dir.path(),
        &PKI_KEY,
        &signed,
        &root_dir.path().join(ROOT_CERT_FILE),
        now,
    )
    .unwrap();
    let authority =
        PkiAuthority::load(server_dir.path(), &PKI_KEY, DEFAULT_LEAF_VALIDITY_SECONDS).unwrap();
    Hierarchy {
        root_dir,
        server_dir,
        authority,
    }
}

pub fn hierarchy(intermediate_days: i64) -> Hierarchy {
    hierarchy_at(intermediate_days, now())
}
