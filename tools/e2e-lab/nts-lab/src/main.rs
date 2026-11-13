//! Servidor NTS-KE + NTP autenticado (RFC 8915) mínimo para o laboratório E2E. NÃO é produto.
//!
//! Por que existe: o AGENT só aceita hora confiável vinda de NTS (DEC-036) e toda coleta/escrita/terminal depende dela;
//! dentro da rede interna do laboratório não há servidor NTS real (sem rede externa). Este programa fala o mínimo do
//! protocolo: NTS-KE em TLS 1.3 (ALPN `ntske/1`, AEAD_AES_SIV_CMAC_256) e a resposta NTPv4 com os campos de extensão
//! (Unique Identifier, Authenticator com cookies novos cifrados). O relógio é o do contêiner (o mesmo do host).
//!
//! Uso: tarantula-lab-nts <cert.pem> <key.pem> <endereço-KE ex. 0.0.0.0:4460> <porta-UDP-NTP> [adiantamento-em-segundos]
//! O adiantamento opcional soma segundos a TODA hora servida: ferramenta de ensaio para mostrar o efeito de um relogio NTS
//! adiantado em relacao ao SERVER (achado do terminal, ver docs/desenvolvimento/homologacao/e2e-linux-lab-13-11-2026.md).
use std::{
    net::SocketAddr,
    sync::Arc,
    time::{SystemTime, UNIX_EPOCH},
};

use aes_siv::{KeyInit, siv::Aes128Siv};
use rand::RngCore;
use rustls::pki_types::{CertificateDer, PrivateKeyDer, pem::PemObject};
use tokio::{
    io::{AsyncReadExt, AsyncWriteExt},
    net::{TcpListener, UdpSocket},
};
use tokio_rustls::TlsAcceptor;

const AEAD_SIV_256: u16 = 15;
const NTS_LABEL: &[u8] = b"EXPORTER-network-time-security";
const NTP_EPOCH_OFFSET: u64 = 2_208_988_800;
static SKEW_SECONDS: std::sync::atomic::AtomicI64 = std::sync::atomic::AtomicI64::new(0);

type Err = Box<dyn std::error::Error + Send + Sync>;

fn cookie_seal(master: &[u8; 32], c2s: &[u8], s2c: &[u8]) -> Vec<u8> {
    let mut plain = c2s.to_vec();
    plain.extend_from_slice(s2c);
    let mut siv = Aes128Siv::new_from_slice(master).expect("32 bytes");
    siv.encrypt([&b"lab-cookie"[..]], &plain).expect("siv")
}

fn cookie_open(master: &[u8; 32], cookie: &[u8]) -> Option<([u8; 32], [u8; 32])> {
    let mut siv = Aes128Siv::new_from_slice(master).ok()?;
    let plain = siv.decrypt([&b"lab-cookie"[..]], cookie).ok()?;
    (plain.len() == 64).then(|| (plain[..32].try_into().unwrap(), plain[32..].try_into().unwrap()))
}

fn record(buf: &mut Vec<u8>, critical: bool, kind: u16, body: &[u8]) {
    let head = kind | if critical { 0x8000 } else { 0 };
    buf.extend_from_slice(&head.to_be_bytes());
    buf.extend_from_slice(&(body.len() as u16).to_be_bytes());
    buf.extend_from_slice(body);
}

async fn key_exchange(
    acceptor: TlsAcceptor,
    tcp: tokio::net::TcpStream,
    master: [u8; 32],
    ntp_port: u16,
) -> Result<(), Err> {
    let mut tls = acceptor.accept(tcp).await?;
    let (mut aead_ok, mut proto_ok) = (false, false);
    loop {
        let mut head = [0u8; 4];
        tls.read_exact(&mut head).await?;
        let kind = u16::from_be_bytes([head[0] & 0x7f, head[1]]);
        let len = u16::from_be_bytes([head[2], head[3]]) as usize;
        let mut body = vec![0u8; len];
        tls.read_exact(&mut body).await?;
        match kind {
            0 => break,
            1 => proto_ok = body.chunks(2).any(|c| c == [0, 0]),
            4 => aead_ok = body.chunks(2).any(|c| u16::from_be_bytes([c[0], c[1]]) == AEAD_SIV_256),
            _ => {}
        }
    }
    if !(aead_ok && proto_ok) {
        let mut out = Vec::new();
        record(&mut out, true, 2, &1u16.to_be_bytes()); // erro "bad request"
        record(&mut out, true, 0, &[]);
        tls.write_all(&out).await?;
        return Ok(());
    }
    let ctx = |direction: u8| [0x00, 0x00, 0x00, AEAD_SIV_256 as u8, direction];
    let c2s: [u8; 32] = tls.get_ref().1.export_keying_material([0u8; 32], NTS_LABEL, Some(&ctx(0)))?;
    let s2c: [u8; 32] = tls.get_ref().1.export_keying_material([0u8; 32], NTS_LABEL, Some(&ctx(1)))?;
    let mut out = Vec::new();
    record(&mut out, true, 1, &[0, 0]);
    record(&mut out, true, 4, &AEAD_SIV_256.to_be_bytes());
    record(&mut out, false, 7, &ntp_port.to_be_bytes());
    for _ in 0..8 {
        record(&mut out, false, 5, &cookie_seal(&master, &c2s, &s2c));
    }
    record(&mut out, true, 0, &[]);
    tls.write_all(&out).await?;
    tls.flush().await?;
    let _ = tls.shutdown().await;
    Ok(())
}

fn ntp_now() -> [u8; 8] {
    let d = SystemTime::now().duration_since(UNIX_EPOCH).expect("clock");
    let skew = SKEW_SECONDS.load(std::sync::atomic::Ordering::Relaxed);
    let secs = (d.as_secs().saturating_add_signed(skew) + NTP_EPOCH_OFFSET) as u32;
    let frac = ((u64::from(d.subsec_nanos()) << 32) / 1_000_000_000) as u32;
    let mut out = [0u8; 8];
    out[..4].copy_from_slice(&secs.to_be_bytes());
    out[4..].copy_from_slice(&frac.to_be_bytes());
    out
}

fn ef(buf: &mut Vec<u8>, kind: u16, body: &[u8]) {
    let padded = (body.len() + 3) & !3;
    buf.extend_from_slice(&kind.to_be_bytes());
    buf.extend_from_slice(&((4 + padded) as u16).to_be_bytes());
    buf.extend_from_slice(body);
    buf.resize(buf.len() + padded - body.len(), 0);
}

/// Devolve a resposta NTS para um pedido NTS válido; qualquer defeito vira `None` (o servidor não responde).
fn answer(master: &[u8; 32], req: &[u8]) -> Option<Vec<u8>> {
    if req.len() < 48 + 28 || req[0] & 0x07 != 3 {
        return None;
    }
    let (mut uid, mut cookie, mut placeholders, mut auth) = (None, None, 0usize, None);
    let mut at = 48;
    while at + 4 <= req.len() {
        let kind = u16::from_be_bytes([req[at], req[at + 1]]);
        let len = u16::from_be_bytes([req[at + 2], req[at + 3]]) as usize;
        if len < 4 || len % 4 != 0 || at + len > req.len() {
            return None;
        }
        let body = &req[at + 4..at + len];
        match kind {
            0x0104 => uid = Some(body.to_vec()),
            0x0204 => cookie = Some(body.to_vec()),
            0x0304 => placeholders += 1,
            0x0404 => {
                auth = Some((at, body.to_vec()));
                break;
            }
            _ => {}
        }
        at += len;
    }
    let (uid, cookie, (auth_at, auth_body)) = (uid?, cookie?, auth?);
    let (c2s, s2c) = cookie_open(master, &cookie)?;
    let nonce_len = u16::from_be_bytes([auth_body[0], auth_body[1]]) as usize;
    let ct_len = u16::from_be_bytes([auth_body[2], auth_body[3]]) as usize;
    let nonce = auth_body.get(4..4 + nonce_len)?;
    let ct_at = 4 + ((nonce_len + 3) & !3);
    let ct = auth_body.get(ct_at..ct_at + ct_len)?;
    Aes128Siv::new_from_slice(&c2s).ok()?.decrypt([&req[..auth_at], nonce], ct).ok()?;

    let now = ntp_now();
    let mut out = vec![0u8; 48];
    out[0] = 0x24; // LI 0, VN 4, modo 4 (servidor)
    out[1] = 1; // estrato 1
    out[2] = req[2];
    out[3] = 0xEC;
    out[8..12].copy_from_slice(&[0, 0, 0, 0x10]); // dispersão da raiz pequena
    out[12..16].copy_from_slice(b"LOCL");
    out[16..24].copy_from_slice(&now);
    out[24..32].copy_from_slice(&req[40..48]); // origem = transmissão do cliente
    out[32..40].copy_from_slice(&now);
    out[40..48].copy_from_slice(&ntp_now());
    ef(&mut out, 0x0104, &uid);
    let mut plain = Vec::new();
    for _ in 0..(placeholders + 1).min(8) {
        ef(&mut plain, 0x0204, &cookie_seal(master, &c2s, &s2c));
    }
    let mut nonce = [0u8; 16];
    rand::thread_rng().fill_bytes(&mut nonce);
    let sealed = Aes128Siv::new_from_slice(&s2c).ok()?.encrypt([&out[..], &nonce[..]], &plain).ok()?;
    let mut body = Vec::new();
    body.extend_from_slice(&16u16.to_be_bytes());
    body.extend_from_slice(&(sealed.len() as u16).to_be_bytes());
    body.extend_from_slice(&nonce);
    body.extend_from_slice(&sealed);
    ef(&mut out, 0x0404, &body);
    Some(out)
}

#[tokio::main]
async fn main() -> Result<(), Err> {
    let args: Vec<String> = std::env::args().collect();
    if args.len() != 5 && args.len() != 6 {
        return Err("uso: tarantula-lab-nts <cert.pem> <key.pem> <endereco-KE> <porta-NTP> [adiantamento-s]".into());
    }
    if let Some(skew) = args.get(5) {
        SKEW_SECONDS.store(skew.parse()?, std::sync::atomic::Ordering::Relaxed);
    }
    let certs = CertificateDer::pem_file_iter(&args[1])?.collect::<Result<Vec<_>, _>>()?;
    let key = PrivateKeyDer::from_pem_file(&args[2])?;
    let provider = Arc::new(rustls::crypto::ring::default_provider());
    let mut config = rustls::ServerConfig::builder_with_provider(provider)
        .with_protocol_versions(&[&rustls::version::TLS13])?
        .with_no_client_auth()
        .with_single_cert(certs, key)?;
    config.alpn_protocols = vec![b"ntske/1".to_vec()];
    let acceptor = TlsAcceptor::from(Arc::new(config));
    let ke: SocketAddr = args[3].parse()?;
    let ntp_port: u16 = args[4].parse()?;
    let mut master = [0u8; 32];
    rand::thread_rng().fill_bytes(&mut master);

    let udp = UdpSocket::bind(SocketAddr::new(ke.ip(), ntp_port)).await?;
    tokio::spawn(async move {
        let mut buf = vec![0u8; 2048];
        while let Ok((n, from)) = udp.recv_from(&mut buf).await {
            match answer(&master, &buf[..n]) {
                Some(reply) => {
                    let _ = udp.send_to(&reply, from).await;
                    eprintln!("ntp: respondido {from} ({n} bytes)");
                }
                None => eprintln!("ntp: pedido DESCARTADO de {from} ({n} bytes)"),
            }
        }
    });
    let listener = TcpListener::bind(ke).await?;
    eprintln!("tarantula-lab-nts: NTS-KE em {ke}, NTP UDP em {ntp_port}");
    loop {
        let (tcp, _) = listener.accept().await?;
        let acceptor = acceptor.clone();
        tokio::spawn(async move {
            if let Err(error) = key_exchange(acceptor, tcp, master, ntp_port).await {
                eprintln!("nts-ke falhou: {error}");
            }
        });
    }
}
