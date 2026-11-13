//! A frota virtual em disco: uma linha JSON por AGENT (identidade emitida pelo `/agent/v1/enroll` real).
//! Material descartável de laboratório: a chave fica em `.local/` (ignorado pelo Git), nunca em log nem em resultado.

use serde::{Deserialize, Serialize};
use std::{fs, io::BufRead, path::Path};

#[derive(Clone, Serialize, Deserialize)]
pub struct Member {
    pub i: u64,
    /// 32 hexadecimais minúsculos (16 bytes).
    pub id: String,
    pub org: String,
    /// PKCS#8 em hexadecimal (ECDSA P-256).
    pub key: String,
    /// Folha e intermediária, PEM.
    pub chain: String,
}

pub fn read(path: &Path) -> Result<Vec<Member>, String> {
    let file = fs::File::open(path).map_err(|e| format!("abrir {}: {e}", path.display()))?;
    let mut out = Vec::new();
    for line in std::io::BufReader::new(file).lines() {
        let line = line.map_err(|e| e.to_string())?;
        if line.trim().is_empty() {
            continue;
        }
        out.push(serde_json::from_str(&line).map_err(|e| format!("linha da frota invalida: {e}"))?);
    }
    Ok(out)
}

pub fn hex(bytes: &[u8]) -> String {
    bytes.iter().map(|b| format!("{b:02x}")).collect()
}

pub fn unhex(text: &str) -> Option<Vec<u8>> {
    if !text.len().is_multiple_of(2) {
        return None;
    }
    (0..text.len() / 2)
        .map(|i| u8::from_str_radix(text.get(2 * i..2 * i + 2)?, 16).ok())
        .collect()
}

pub fn id16(text: &str) -> Option<[u8; 16]> {
    unhex(text)?.try_into().ok()
}

const B64: &[u8; 64] = b"ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/";

fn base64(data: &[u8]) -> String {
    let mut out = String::with_capacity(data.len().div_ceil(3) * 4);
    for chunk in data.chunks(3) {
        let n = (u32::from(chunk[0]) << 16)
            | (u32::from(*chunk.get(1).unwrap_or(&0)) << 8)
            | u32::from(*chunk.get(2).unwrap_or(&0));
        out.push(B64[(n >> 18) as usize & 63] as char);
        out.push(B64[(n >> 12) as usize & 63] as char);
        out.push(if chunk.len() > 1 {
            B64[(n >> 6) as usize & 63] as char
        } else {
            '='
        });
        out.push(if chunk.len() > 2 {
            B64[n as usize & 63] as char
        } else {
            '='
        });
    }
    out
}

pub fn pem(label: &str, der: &[u8]) -> String {
    let body = base64(der);
    let mut out = format!("-----BEGIN {label}-----\n");
    for line in body.as_bytes().chunks(64) {
        out.push_str(std::str::from_utf8(line).unwrap_or_default());
        out.push('\n');
    }
    out.push_str(&format!("-----END {label}-----\n"));
    out
}

impl Member {
    pub fn key_pem(&self) -> Option<String> {
        Some(pem("PRIVATE KEY", &unhex(&self.key)?))
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn base64_matches_the_rfc_4648_vectors() {
        assert_eq!(base64(b""), "");
        assert_eq!(base64(b"f"), "Zg==");
        assert_eq!(base64(b"fo"), "Zm8=");
        assert_eq!(base64(b"foo"), "Zm9v");
        assert_eq!(base64(b"foobar"), "Zm9vYmFy");
    }

    #[test]
    fn hex_round_trips_and_rejects_odd_or_non_hex_text() {
        assert_eq!(unhex(&hex(&[0, 255, 16])), Some(vec![0, 255, 16]));
        assert_eq!(unhex("abc"), None);
        assert_eq!(unhex("zz"), None);
        assert_eq!(id16(&"ab".repeat(16)).map(|i| i[0]), Some(0xab));
        assert_eq!(id16("abcd"), None);
    }
}
