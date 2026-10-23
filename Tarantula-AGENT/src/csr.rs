//! Geracao do par de chaves ECDSA P-256 e do CSR PKCS#10 do AGENT (02-T10).
//!
//! A chave privada nasce e fica no AGENT: esta camada so a devolve em memoria
//! `Zeroizing` para quem vai sela-la (ver `identity`). O CSR e assinado pela
//! propria chave (prova de posse, RFC 2986); o SERVER define assunto, SAN e EKU
//! do certificado e nunca copia nada do CSR alem da chave publica.

use std::fmt;

use ring::{
    rand::SystemRandom,
    signature::{ECDSA_P256_SHA256_ASN1_SIGNING, EcdsaKeyPair, KeyPair},
};
use zeroize::Zeroizing;

const MAX_COMMON_NAME: usize = 64;
/// SubjectPublicKeyInfo de P-256 sem o ponto: SEQUENCE{ SEQUENCE{ id-ecPublicKey, prime256v1 }, BIT STRING(0 unused, 65 bytes) }.
const P256_SPKI_PREFIX: [u8; 26] = [
    0x30, 0x59, 0x30, 0x13, 0x06, 0x07, 0x2a, 0x86, 0x48, 0xce, 0x3d, 0x02, 0x01, 0x06, 0x08, 0x2a,
    0x86, 0x48, 0xce, 0x3d, 0x03, 0x01, 0x07, 0x03, 0x42, 0x00,
];
/// AlgorithmIdentifier ecdsa-with-SHA256 (1.2.840.10045.4.3.2), sem parametros.
const ECDSA_SHA256_ALGORITHM: [u8; 12] = [
    0x30, 0x0a, 0x06, 0x08, 0x2a, 0x86, 0x48, 0xce, 0x3d, 0x04, 0x03, 0x02,
];
/// OID commonName (2.5.4.3).
const OID_COMMON_NAME: [u8; 5] = [0x06, 0x03, 0x55, 0x04, 0x03];

#[derive(Debug, Eq, PartialEq)]
pub enum CsrError {
    InvalidCommonName,
    KeyGeneration,
    InvalidKey,
    Signing,
}

impl fmt::Display for CsrError {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        formatter.write_str(match self {
            Self::InvalidCommonName => "invalid CSR common name",
            Self::KeyGeneration => "key pair generation failed",
            Self::InvalidKey => "invalid private key",
            Self::Signing => "CSR signing failed",
        })
    }
}

impl std::error::Error for CsrError {}

/// Gera uma chave ECDSA P-256 nova e a devolve como PKCS#8 DER.
pub fn generate_pkcs8() -> Result<Zeroizing<Vec<u8>>, CsrError> {
    let rng = SystemRandom::new();
    let document = EcdsaKeyPair::generate_pkcs8(&ECDSA_P256_SHA256_ASN1_SIGNING, &rng)
        .map_err(|_| CsrError::KeyGeneration)?;
    Ok(Zeroizing::new(document.as_ref().to_vec()))
}

/// Ponto publico nao comprimido (65 bytes) da chave PKCS#8.
pub fn public_key(pkcs8: &[u8]) -> Result<Vec<u8>, CsrError> {
    Ok(load(pkcs8)?.public_key().as_ref().to_vec())
}

fn load(pkcs8: &[u8]) -> Result<EcdsaKeyPair, CsrError> {
    EcdsaKeyPair::from_pkcs8(&ECDSA_P256_SHA256_ASN1_SIGNING, pkcs8, &SystemRandom::new())
        .map_err(|_| CsrError::InvalidKey)
}

/// Monta o CSR DER assinado pela chave. `common_name` e apenas rotulo de
/// diagnostico (ASCII, 1..=64); o SERVER o ignora ao emitir.
pub fn build_csr_der(pkcs8: &[u8], common_name: &str) -> Result<Vec<u8>, CsrError> {
    if common_name.is_empty()
        || common_name.len() > MAX_COMMON_NAME
        || !common_name
            .bytes()
            .all(|byte| byte.is_ascii_alphanumeric() || b"-_:.".contains(&byte))
    {
        return Err(CsrError::InvalidCommonName);
    }
    let key = load(pkcs8)?;

    let name_attribute = der(
        0x30,
        &[&OID_COMMON_NAME, &der(0x0c, &[common_name.as_bytes()])],
    );
    let subject = der(0x30, &[&der(0x31, &[&name_attribute])]);
    let mut spki = P256_SPKI_PREFIX.to_vec();
    spki.extend_from_slice(key.public_key().as_ref());
    // attributes [0] vazio: nenhuma extensao solicitada.
    let info = der(0x30, &[&[0x02, 0x01, 0x00], &subject, &spki, &[0xa0, 0x00]]);

    let signature = key
        .sign(&SystemRandom::new(), &info)
        .map_err(|_| CsrError::Signing)?;
    let mut bit_string = vec![0x00];
    bit_string.extend_from_slice(signature.as_ref());
    Ok(der(
        0x30,
        &[&info, &ECDSA_SHA256_ALGORITHM, &der(0x03, &[&bit_string])],
    ))
}

/// Codifica `data` como PEM com o rotulo dado (base64, linhas de 64).
pub fn pem_encode(label: &str, data: &[u8]) -> Zeroizing<Vec<u8>> {
    const ALPHABET: &[u8; 64] = b"ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/";
    let mut text = Zeroizing::new(Vec::with_capacity(data.len() * 4 / 3 + 80));
    text.extend_from_slice(format!("-----BEGIN {label}-----\n").as_bytes());
    let mut line = 0;
    for chunk in data.chunks(3) {
        let value = (u32::from(chunk[0]) << 16)
            | (u32::from(*chunk.get(1).unwrap_or(&0)) << 8)
            | u32::from(*chunk.get(2).unwrap_or(&0));
        for (index, shift) in [18, 12, 6, 0].into_iter().enumerate() {
            text.push(if index <= chunk.len() {
                ALPHABET[((value >> shift) & 0x3f) as usize]
            } else {
                b'='
            });
            line += 1;
            if line == 64 {
                text.push(b'\n');
                line = 0;
            }
        }
    }
    if line != 0 {
        text.push(b'\n');
    }
    text.extend_from_slice(format!("-----END {label}-----\n").as_bytes());
    text
}

fn der(tag: u8, parts: &[&[u8]]) -> Vec<u8> {
    let length: usize = parts.iter().map(|part| part.len()).sum();
    let mut out = vec![tag];
    match length {
        0..=127 => out.push(length as u8),
        128..=255 => out.extend_from_slice(&[0x81, length as u8]),
        256..=0xFFFF => out.extend_from_slice(&[0x82, (length >> 8) as u8, length as u8]),
        // Todo conteudo deste modulo e pequeno e limitado (CN <= 64, SPKI fixo); mais que
        // isso e bug do chamador e nunca deve ser truncado em silencio.
        _ => panic!("DER content longer than 65535 bytes is not supported"),
    }
    for part in parts {
        out.extend_from_slice(part);
    }
    out
}

#[cfg(test)]
mod tests {
    use super::*;
    use ring::signature::{ECDSA_P256_SHA256_ASN1, UnparsedPublicKey};
    use x509_parser::{asn1_rs::FromDer, certification_request::X509CertificationRequest};

    /// Verificacao independente do codigo sob teste: x509-parser extrai campos e
    /// o ring confere a assinatura sobre o `certificationRequestInfo` bruto.
    fn verify(csr: &[u8]) -> Result<(), ()> {
        let (rest, request) = X509CertificationRequest::from_der(csr).map_err(|_| ())?;
        if !rest.is_empty() {
            return Err(());
        }
        let key = request
            .certification_request_info
            .subject_pki
            .subject_public_key
            .data
            .as_ref();
        UnparsedPublicKey::new(&ECDSA_P256_SHA256_ASN1, key)
            .verify(
                request.certification_request_info.raw,
                request.signature_value.data.as_ref(),
            )
            .map_err(|_| ())
    }

    #[test]
    fn csr_carries_the_public_key_and_a_valid_proof_of_possession() {
        let pkcs8 = generate_pkcs8().unwrap();
        let csr = build_csr_der(&pkcs8, "agent:0123456789abcdef0123456789abcdef").unwrap();
        verify(&csr).unwrap();

        let (_, request) = X509CertificationRequest::from_der(&csr).unwrap();
        let info = &request.certification_request_info;
        assert_eq!(
            info.subject_pki.subject_public_key.data.as_ref(),
            public_key(&pkcs8).unwrap().as_slice()
        );
        assert_eq!(
            info.subject.iter_common_name().next().unwrap().as_str(),
            Ok("agent:0123456789abcdef0123456789abcdef")
        );
        assert_eq!(
            request.signature_algorithm.algorithm.to_id_string(),
            "1.2.840.10045.4.3.2"
        );
        assert!(
            info.attributes().is_empty(),
            "no extension may be requested"
        );
    }

    #[test]
    fn any_tampering_with_the_signed_request_breaks_the_proof() {
        let pkcs8 = generate_pkcs8().unwrap();
        let csr = build_csr_der(&pkcs8, "agent-a").unwrap();
        verify(&csr).unwrap();
        // Troca o ultimo caractere do CN ("agent-a" -> "agent-b").
        let position = csr.windows(7).position(|part| part == b"agent-a").unwrap() + 6;
        let mut forged = csr.clone();
        forged[position] = b'b';
        assert!(verify(&forged).is_err());
    }

    #[test]
    fn a_csr_signed_by_another_key_does_not_prove_possession() {
        let victim = generate_pkcs8().unwrap();
        let attacker = generate_pkcs8().unwrap();
        let honest = build_csr_der(&victim, "agent-a").unwrap();
        // Mantem o SPKI da vitima e troca a assinatura pela do atacante.
        let (_, honest_request) = X509CertificationRequest::from_der(&honest).unwrap();
        let attacker_csr = build_csr_der(&attacker, "agent-a").unwrap();
        let (_, attacker_request) = X509CertificationRequest::from_der(&attacker_csr).unwrap();
        let key = honest_request
            .certification_request_info
            .subject_pki
            .subject_public_key
            .data
            .as_ref();
        assert!(
            UnparsedPublicKey::new(&ECDSA_P256_SHA256_ASN1, key)
                .verify(
                    honest_request.certification_request_info.raw,
                    attacker_request.signature_value.data.as_ref(),
                )
                .is_err()
        );
    }

    #[test]
    fn keys_are_fresh_and_garbage_or_foreign_keys_are_rejected() {
        let a = generate_pkcs8().unwrap();
        let b = generate_pkcs8().unwrap();
        assert_ne!(*a, *b);
        assert_eq!(public_key(b"not a key"), Err(CsrError::InvalidKey));
        assert_eq!(build_csr_der(&[], "agent-a"), Err(CsrError::InvalidKey));
        let mut truncated = a.to_vec();
        truncated.truncate(truncated.len() / 2);
        assert_eq!(public_key(&truncated), Err(CsrError::InvalidKey));
    }

    #[test]
    fn der_length_encoding_covers_every_form_and_refuses_to_truncate() {
        for (length, header) in [
            (0_usize, vec![0x04, 0x00]),
            (127, vec![0x04, 0x7f]),
            (128, vec![0x04, 0x81, 0x80]),
            (255, vec![0x04, 0x81, 0xff]),
            (256, vec![0x04, 0x82, 0x01, 0x00]),
            (65_535, vec![0x04, 0x82, 0xff, 0xff]),
        ] {
            let encoded = der(0x04, &[&vec![7; length]]);
            assert_eq!(&encoded[..header.len()], header.as_slice(), "{length}");
            assert_eq!(encoded.len(), header.len() + length);
        }
        let too_long = std::panic::catch_unwind(|| der(0x04, &[&vec![7; 65_536]]));
        assert!(
            too_long.is_err(),
            "lengths above 65535 must not be truncated"
        );
    }

    #[test]
    fn common_name_is_a_restricted_label() {
        let pkcs8 = generate_pkcs8().unwrap();
        for bad in ["", "has space", "a/b", "caf\u{e9}", &"x".repeat(65), "x\0y"] {
            assert_eq!(
                build_csr_der(&pkcs8, bad),
                Err(CsrError::InvalidCommonName),
                "{bad:?}"
            );
        }
        assert!(build_csr_der(&pkcs8, &"x".repeat(64)).is_ok());
    }

    #[test]
    fn pem_encoding_round_trips_through_an_independent_decoder() {
        for length in [0_usize, 1, 2, 3, 4, 47, 48, 49, 100] {
            let data: Vec<u8> = (0..length).map(|index| index as u8 ^ 0xa5).collect();
            let pem = pem_encode("TEST", &data);
            let (_, parsed) = x509_parser::pem::parse_x509_pem(&pem)
                .unwrap_or_else(|_| panic!("pem parse failed for length {length}"));
            assert_eq!(parsed.label, "TEST");
            assert_eq!(parsed.contents, data);
        }
    }
}
