//! Inscrição em massa pelo caminho REAL do produto: `POST /agent/v1/enroll` (HTTPS, grant de uso único, CSR com prova de
//! posse). Cada AGENT gera a própria chave P-256. O limite de taxa do SERVER (por endereço de origem e global) NÃO é
//! contornado: o gerador respeita o teto global e espalha as origens por endereços de loopback distintos, que é como o
//! limite por endereço se comporta com agentes em máquinas diferentes.

use crate::fleet::{self, Member};
use ring::{
    rand::{SecureRandom, SystemRandom},
    signature::{ECDSA_P256_SHA256_ASN1_SIGNING, EcdsaKeyPair, KeyPair},
};
use rustls::{
    ClientConfig, RootCertStore, pki_types::CertificateDer, pki_types::ServerName,
    pki_types::pem::PemObject,
};
use serde::Deserialize;
use std::{
    net::{Ipv4Addr, SocketAddr},
    path::PathBuf,
    sync::{
        Arc, Mutex,
        atomic::{AtomicU64, Ordering::Relaxed},
    },
    time::{Duration, Instant},
};
use tokio::{
    io::{AsyncReadExt, AsyncWriteExt},
    net::TcpSocket,
    sync::Semaphore,
    time::sleep,
};
use tokio_rustls::TlsConnector;

#[derive(Deserialize)]
struct Grant {
    org: String,
    token: String,
}

pub struct Opts {
    pub tokens: PathBuf,
    pub out: PathBuf,
    pub addr: SocketAddr,
    pub ca: PathBuf,
    pub server_name: String,
    pub per_min: u64,
    pub concurrency: usize,
    pub start_index: u64,
}

fn der(tag: u8, parts: &[&[u8]]) -> Vec<u8> {
    let length: usize = parts.iter().map(|p| p.len()).sum();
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

/// Mesma estrutura de `Tarantula-AGENT/src/csr.rs::build_csr_der` (PKCS#10, ECDSA P-256/SHA-256, CN = `agent:<id>`).
fn csr_der(key: &EcdsaKeyPair, common_name: &str) -> Result<Vec<u8>, String> {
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
    let signature = key
        .sign(&SystemRandom::new(), &info)
        .map_err(|_| "assinatura do CSR".to_owned())?;
    let mut bits = vec![0x00];
    bits.extend_from_slice(signature.as_ref());
    Ok(der(0x30, &[&info, &ECDSA_SHA256, &der(0x03, &[&bits])]))
}

/// Endereço de origem de loopback do pedido número `slot`: um por pedido, para que o limite POR ENDEREÇO do SERVER
/// (10/min) não seja o fator que limita a frota; o limite GLOBAL (600/min) continua valendo e é respeitado.
fn source_ip(slot: u64) -> Ipv4Addr {
    Ipv4Addr::new(
        127,
        30 + ((slot / 62_500) % 200) as u8,
        ((slot / 250) % 250) as u8 + 1,
        (slot % 250) as u8 + 1,
    )
}

pub fn tls_connector(ca_pem: &[u8]) -> Result<TlsConnector, String> {
    let mut roots = RootCertStore::empty();
    for cert in CertificateDer::pem_slice_iter(ca_pem) {
        roots
            .add(cert.map_err(|e| e.to_string())?)
            .map_err(|e| e.to_string())?;
    }
    let mut config =
        ClientConfig::builder_with_provider(Arc::new(rustls::crypto::ring::default_provider()))
            .with_protocol_versions(&[&rustls::version::TLS13, &rustls::version::TLS12])
            .map_err(|e| e.to_string())?
            .with_root_certificates(roots)
            .with_no_client_auth();
    config.alpn_protocols = vec![b"http/1.1".to_vec()];
    Ok(TlsConnector::from(Arc::new(config)))
}

enum Outcome {
    Done(String),
    /// 429: espera e tenta de novo (nao consome o grant).
    RateLimited,
    Retry(String),
    Fatal(String),
}

async fn post(opts: &Opts, tls: &TlsConnector, slot: u64, token: &str, body: &str) -> Outcome {
    let socket = match TcpSocket::new_v4() {
        Ok(s) => s,
        Err(e) => return Outcome::Retry(format!("socket: {e}")),
    };
    if socket.bind(SocketAddr::from((source_ip(slot), 0))).is_err() {
        return Outcome::Retry("bind da origem".into());
    }
    let work = async {
        let tcp = socket
            .connect(opts.addr)
            .await
            .map_err(|e| format!("connect: {e}"))?;
        let name = ServerName::try_from(opts.server_name.clone()).map_err(|e| e.to_string())?;
        let mut stream = tls
            .connect(name, tcp)
            .await
            .map_err(|e| format!("tls: {e}"))?;
        let head = format!(
            "POST /agent/v1/enroll HTTP/1.1\r\nHost: {}\r\nAuthorization: Bearer {token}\r\nContent-Type: application/json\r\nAccept: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n",
            opts.addr,
            body.len()
        );
        stream
            .write_all(head.as_bytes())
            .await
            .map_err(|e| e.to_string())?;
        stream
            .write_all(body.as_bytes())
            .await
            .map_err(|e| e.to_string())?;
        stream.flush().await.map_err(|e| e.to_string())?;
        let mut raw = Vec::new();
        // O SERVER fecha a conexao (`Connection: close`); um corte de TLS sem close_notify depois do corpo vira EOF.
        let _ = stream.read_to_end(&mut raw).await;
        Ok::<_, String>(raw)
    };
    let raw = match tokio::time::timeout(Duration::from_secs(30), work).await {
        Ok(Ok(raw)) => raw,
        Ok(Err(e)) => return Outcome::Retry(e),
        Err(_) => return Outcome::Retry("timeout".into()),
    };
    let text = String::from_utf8_lossy(&raw).into_owned();
    let status: u16 = text
        .split_whitespace()
        .nth(1)
        .and_then(|s| s.parse().ok())
        .unwrap_or(0);
    let body = text.split("\r\n\r\n").nth(1).unwrap_or("").to_owned();
    // Corpo com `Transfer-Encoding: chunked`: o JSON e o trecho entre as chaves externas.
    let json = match (body.find('{'), body.rfind('}')) {
        (Some(a), Some(b)) if b > a => body[a..=b].to_owned(),
        _ => body,
    };
    match status {
        200 | 201 => Outcome::Done(json),
        429 => Outcome::RateLimited,
        500..=599 => Outcome::Retry(format!("http {status}")),
        _ => Outcome::Fatal(format!("http {status}")),
    }
}

pub async fn run(opts: Opts, count: u64) -> Result<(), String> {
    if !opts.addr.ip().is_loopback() {
        return Err("--addr deve ser de loopback: a inscricao em massa so roda contra um SERVER descartavel de laboratorio".into());
    }
    let grants: Vec<Grant> = std::fs::read_to_string(&opts.tokens)
        .map_err(|e| format!("tokens: {e}"))?
        .lines()
        .filter(|l| !l.trim().is_empty())
        .map(|l| serde_json::from_str(l).map_err(|e| format!("token: {e}")))
        .collect::<Result<_, _>>()?;
    let first = opts.start_index as usize;
    let last = (first + count as usize).min(grants.len());
    if first >= last {
        return Err("nenhum grant para inscrever".into());
    }
    let tls = tls_connector(&std::fs::read(&opts.ca).map_err(|e| format!("ca: {e}"))?)?;
    let opts = Arc::new(opts);
    let out = Arc::new(Mutex::new(
        std::fs::OpenOptions::new()
            .create(true)
            .append(true)
            .open(&opts.out)
            .map_err(|e| e.to_string())?,
    ));
    let concurrency = opts.concurrency;
    let sem = Arc::new(Semaphore::new(concurrency));
    let started = Instant::now();
    let slot = Arc::new(AtomicU64::new(0));
    let (ok, failed, limited) = (
        Arc::new(AtomicU64::new(0)),
        Arc::new(AtomicU64::new(0)),
        Arc::new(AtomicU64::new(0)),
    );
    let spacing = Duration::from_secs_f64(60.0 / opts.per_min as f64);
    let mut tasks = tokio::task::JoinSet::new();
    for (index, grant) in grants.iter().enumerate().take(last).skip(first) {
        let permit = sem
            .clone()
            .acquire_owned()
            .await
            .map_err(|e| e.to_string())?;
        let (opts, tls, out, slot) = (opts.clone(), tls.clone(), out.clone(), slot.clone());
        let (ok, failed, limited) = (ok.clone(), failed.clone(), limited.clone());
        let org = grant.org.clone();
        let token = grant.token.clone();
        tasks.spawn(async move {
            let _permit = permit;
            let rng = SystemRandom::new();
            let mut id = [0_u8; 16];
            if rng.fill(&mut id).is_err() {
                failed.fetch_add(1, Relaxed);
                return;
            }
            id[0] |= 1; // nunca todo zero
            let id_hex = fleet::hex(&id);
            let Ok(doc) = EcdsaKeyPair::generate_pkcs8(&ECDSA_P256_SHA256_ASN1_SIGNING, &rng) else {
                failed.fetch_add(1, Relaxed);
                return;
            };
            let Ok(key) = EcdsaKeyPair::from_pkcs8(&ECDSA_P256_SHA256_ASN1_SIGNING, doc.as_ref(), &rng) else {
                failed.fetch_add(1, Relaxed);
                return;
            };
            let pkcs8 = doc.as_ref().to_vec();
            let Ok(csr) = csr_der(&key, &format!("agent:{id_hex}")) else {
                failed.fetch_add(1, Relaxed);
                return;
            };
            let body = serde_json::json!({"agent_instance_id": id_hex, "csr_pem": fleet::pem("CERTIFICATE REQUEST", &csr)}).to_string();
            let mut last = String::from("sem tentativa");
            for attempt in 0..6_u32 {
                // Cada tentativa toma um novo lugar na fila global: o ritmo medio nunca passa de `per_min`.
                let n = slot.fetch_add(1, Relaxed);
                let due = started + spacing.mul_f64(n as f64);
                if let Some(wait) = due.checked_duration_since(Instant::now()) {
                    sleep(wait).await;
                }
                match post(&opts, &tls, n, &token, &body).await {
                    Outcome::Done(json) => {
                        let parsed: serde_json::Value = serde_json::from_str(&json).unwrap_or_default();
                        let Some(chain) = parsed["certificate_chain_pem"].as_str() else {
                            failed.fetch_add(1, Relaxed);
                            return;
                        };
                        let member = Member {
                            i: index as u64,
                            id: id_hex,
                            org,
                            key: fleet::hex(&pkcs8),
                            chain: chain.to_owned(),
                        };
                        if let (Ok(line), Ok(mut file)) = (serde_json::to_string(&member), out.lock()) {
                            use std::io::Write;
                            let _ = writeln!(file, "{line}");
                        }
                        ok.fetch_add(1, Relaxed);
                        return;
                    }
                    Outcome::RateLimited => {
                        limited.fetch_add(1, Relaxed);
                        sleep(Duration::from_secs(5)).await;
                    }
                    Outcome::Retry(why) => {
                        last = why;
                        sleep(Duration::from_millis(500 * u64::from(attempt + 1))).await;
                    }
                    Outcome::Fatal(why) => {
                        last = why;
                        break;
                    }
                }
            }
            if failed.fetch_add(1, Relaxed) < 5 {
                eprintln!("inscricao do indice {index} falhou: {last}");
            }
        });
        if tasks.len() > 4 * concurrency {
            let _ = tasks.join_next().await;
        }
    }
    while tasks.join_next().await.is_some() {}
    let secs = started.elapsed().as_secs_f64();
    println!(
        "{}",
        serde_json::json!({"enrolled": ok.load(Relaxed), "failed": failed.load(Relaxed), "rate_limited_429": limited.load(Relaxed),
            "wall_secs": secs, "per_min": ok.load(Relaxed) as f64 * 60.0 / secs.max(0.001)})
    );
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn source_addresses_are_distinct_loopback_and_never_a_network_or_broadcast_octet() {
        let mut seen = std::collections::HashSet::new();
        for slot in 0..70_000 {
            let ip = source_ip(slot);
            assert!(ip.is_loopback());
            assert!(ip.octets()[3] != 0 && ip.octets()[3] != 255 && ip.octets()[2] != 0);
            assert!(seen.insert(ip), "slot {slot} repete {ip}");
        }
    }
}
