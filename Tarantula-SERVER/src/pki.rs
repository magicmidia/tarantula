//! PKI gerenciada do AGENT no SERVER (02-T9; `docs/arquitetura/PKI-AGENT.md` v1.1, DEC-126).
//!
//! Hierarquia: raiz offline (so existe na maquina da raiz, nunca no processo `serve`) ->
//! intermediaria restrita a clientAuth (chave selada em repouso no diretorio do SERVER) -> folha do
//! AGENT. Os certificados sao montados em DER aqui, com `ring`, sem crate X.509; o CSR e lido por
//! um parser estrito da unica forma que o AGENT emite; toda folha e conferida com o mesmo
//! verificador do handshake (`WebPkiClientVerifier`) antes de sair.

use std::fmt;

use ring::digest::{SHA256, digest};

pub mod authority;
pub mod cert;
pub mod cli;
pub mod config;
pub mod csr;
mod der;
pub mod vault;

pub use authority::{IssuedLeaf, PkiAuthority};
pub use config::PkiMode;
pub use csr::{CsrError, ParsedCsr, parse_csr};

#[derive(Debug, Clone, Copy, Eq, PartialEq)]
pub enum PkiError {
    /// DER malformado, fora da forma minima ou acima do teto.
    Der,
    /// Instante fora do que `UTCTime` representa, ou data invalida.
    Time,
    /// Chave ou certificado que nao e da forma aceita (P-256 / ECDSA-SHA256).
    Key,
    /// Falha do ring (aleatoriedade, assinatura).
    Crypto,
    /// A cadeia nao passa no verificador do handshake.
    Chain,
    /// O relogio do SERVER esta fora da validade da intermediaria: nao emite.
    Clock,
    /// Arquivo ausente, nao regular, com permissao ampla, grande demais ou ja existente.
    File,
    /// Conteudo selado ilegivel: adulterado, de outra chave ou senha errada.
    Sealed,
    /// A chave privada da raiz esta no diretorio do processo de servico: falha fechada.
    RootKeyPresent,
    /// O certificado importado nao cumpre o perfil da intermediaria.
    Profile,
}

impl fmt::Display for PkiError {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        formatter.write_str(match self {
            Self::Der => "malformed or out-of-profile DER",
            Self::Time => "invalid or unrepresentable time",
            Self::Key => "unsupported or invalid key material",
            Self::Crypto => "cryptographic operation failed",
            Self::Chain => "certificate chain did not verify",
            Self::Clock => "server clock is outside the issuing CA validity",
            Self::File => "PKI file is missing, unsafe, oversized or already exists",
            Self::Sealed => "sealed material is unreadable (tampered, wrong key or wrong password)",
            Self::RootKeyPresent => "the root private key must never be on the service host",
            Self::Profile => "certificate does not match the required profile",
        })
    }
}

impl std::error::Error for PkiError {}

pub fn sha256(data: &[u8]) -> [u8; 32] {
    let mut out = [0_u8; 32];
    out.copy_from_slice(digest(&SHA256, data).as_ref());
    out
}

pub fn hex(bytes: &[u8]) -> String {
    const HEX: &[u8; 16] = b"0123456789abcdef";
    let mut out = String::with_capacity(bytes.len() * 2);
    for byte in bytes {
        out.push(HEX[usize::from(byte >> 4)] as char);
        out.push(HEX[usize::from(byte & 0x0f)] as char);
    }
    out
}

/// Hexadecimal minusculo de comprimento exato; qualquer outra coisa e `None`.
pub fn decode_hex_exact<const N: usize>(text: &str) -> Option<[u8; N]> {
    let bytes = text.as_bytes();
    if bytes.len() != N * 2 {
        return None;
    }
    let mut out = [0_u8; N];
    for (index, pair) in bytes.chunks_exact(2).enumerate() {
        let nibble = |byte: u8| match byte {
            b'0'..=b'9' => Some(byte - b'0'),
            b'a'..=b'f' => Some(byte - b'a' + 10),
            _ => None,
        };
        out[index] = (nibble(pair[0])? << 4) | nibble(pair[1])?;
    }
    Some(out)
}

// ---- PEM (base64 estrito) ---------------------------------------------------------------------

const BASE64: &[u8; 64] = b"ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/";

/// Bloco PEM com linhas de 64 caracteres e `\n`.
pub fn pem_encode(label: &str, data: &[u8]) -> String {
    let mut text = format!("-----BEGIN {label}-----\n");
    let mut line = 0;
    for chunk in data.chunks(3) {
        let value = (u32::from(chunk[0]) << 16)
            | (u32::from(*chunk.get(1).unwrap_or(&0)) << 8)
            | u32::from(*chunk.get(2).unwrap_or(&0));
        for (index, shift) in [18, 12, 6, 0].into_iter().enumerate() {
            text.push(if index <= chunk.len() {
                BASE64[((value >> shift) & 0x3f) as usize] as char
            } else {
                '='
            });
            line += 1;
            if line == 64 {
                text.push('\n');
                line = 0;
            }
        }
    }
    if line != 0 {
        text.push('\n');
    }
    text.push_str(&format!("-----END {label}-----\n"));
    text
}

/// Decodifica UM bloco PEM com o rotulo esperado: base64 canonico (preenchimento correto, bits
/// de preenchimento zerados), `\n` ou `\r\n` entre linhas, nada antes ou depois do bloco alem de
/// espacos em branco finais.
pub fn pem_decode(label: &str, text: &str) -> Option<Vec<u8>> {
    let begin = format!("-----BEGIN {label}-----");
    let end = format!("-----END {label}-----");
    let body = text.trim_end().strip_prefix(begin.as_str())?;
    let body = body.strip_suffix(end.as_str())?;
    let body = body
        .strip_prefix("\r\n")
        .or_else(|| body.strip_prefix('\n'))?;
    let mut symbols = Vec::with_capacity(body.len());
    for line in body.split('\n') {
        let line = line.strip_suffix('\r').unwrap_or(line);
        if line.len() > 64 {
            return None;
        }
        symbols.extend_from_slice(line.as_bytes());
    }
    if symbols.is_empty() || symbols.len() % 4 != 0 {
        return None;
    }
    let value = |byte: u8| BASE64.iter().position(|candidate| *candidate == byte);
    let mut out = Vec::with_capacity(symbols.len() / 4 * 3);
    let groups = symbols.len() / 4;
    for (index, group) in symbols.chunks_exact(4).enumerate() {
        let padding = group.iter().rev().take_while(|byte| **byte == b'=').count();
        if padding > 2 || (padding > 0 && index + 1 != groups) {
            return None;
        }
        let mut acc = 0_u32;
        for symbol in &group[..4 - padding] {
            acc = (acc << 6) | u32::try_from(value(*symbol)?).ok()?;
        }
        acc <<= 6 * padding as u32;
        let bytes = acc.to_be_bytes();
        // Bits de preenchimento precisam ser zero (forma canonica).
        if padding == 1 && bytes[3] != 0 || padding == 2 && (bytes[2] != 0 || bytes[3] != 0) {
            return None;
        }
        out.extend_from_slice(&bytes[1..4 - padding]);
    }
    Some(out)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn pem_round_trips_for_every_padding_length_and_rejects_non_canonical_text() {
        for length in [1_usize, 2, 3, 4, 47, 48, 49, 100, 300] {
            let data: Vec<u8> = (0..length).map(|index| index as u8 ^ 0xa5).collect();
            let pem = pem_encode("TEST", &data);
            assert_eq!(pem_decode("TEST", &pem), Some(data), "{length}");
        }
        let good = pem_encode("TEST", b"abcd");
        assert!(pem_decode("OTHER", &good).is_none());
        assert!(pem_decode("TEST", &format!("x{good}")).is_none());
        assert!(pem_decode("TEST", &format!("{good}{good}")).is_none());
        // 'YWJjZB==' decodifica "abcd" mas 'YWJjZC==' tem bits de preenchimento ligados.
        let canonical = "-----BEGIN TEST-----\nYWJjZA==\n-----END TEST-----\n";
        let sloppy = "-----BEGIN TEST-----\nYWJjZB==\n-----END TEST-----\n";
        assert_eq!(pem_decode("TEST", canonical), Some(b"abcd".to_vec()));
        assert!(pem_decode("TEST", sloppy).is_none());
        let stray = "-----BEGIN TEST-----\nYW Jj\n-----END TEST-----\n";
        assert!(pem_decode("TEST", stray).is_none());
    }

    #[test]
    fn exact_hex_accepts_only_lowercase_of_the_right_length() {
        assert_eq!(decode_hex_exact::<2>("00ff"), Some([0, 255]));
        assert!(decode_hex_exact::<2>("00FF").is_none());
        assert!(decode_hex_exact::<2>("00f").is_none());
        assert!(decode_hex_exact::<2>("00fg").is_none());
        assert_eq!(hex(&[0, 255]), "00ff");
    }
}
