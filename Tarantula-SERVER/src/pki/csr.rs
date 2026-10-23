//! Parser estrito do CSR PKCS#10 do AGENT (PKI-AGENT.md §3).
//!
//! Aceita a unica forma que `Tarantula-AGENT/src/csr.rs` emite (tambem a do `openssl req` com
//! ECDSA P-256): versao 0, SPKI exatamente `P256_SPKI_PREFIX` + ponto de 65 bytes, algoritmo de
//! assinatura ecdsa-with-SHA256 sem parametros, nenhuma sobra de byte, <= 4 KiB, formas DER
//! minimas e prova de posse verificada. Assunto e atributos (inclusive extensoes solicitadas) sao
//! lidos so para checar a estrutura e IGNORADOS: o SERVER define tudo do certificado.

use ring::signature::{ECDSA_P256_SHA256_ASN1, UnparsedPublicKey};

use super::{
    PkiError,
    der::{Element, Reader, TAG_BIT_STRING, TAG_INTEGER, TAG_OID, TAG_SEQUENCE, single, tlv},
    sha256,
};

pub const MAX_CSR_BYTES: usize = 4096;

/// SubjectPublicKeyInfo de P-256 sem o ponto: SEQUENCE{ SEQUENCE{ id-ecPublicKey, prime256v1 },
/// BIT STRING(0 bits nao usados, 65 bytes) }. Igual a `P256_SPKI_PREFIX` do AGENT.
pub(super) const P256_SPKI_PREFIX: [u8; 26] = [
    0x30, 0x59, 0x30, 0x13, 0x06, 0x07, 0x2a, 0x86, 0x48, 0xce, 0x3d, 0x02, 0x01, 0x06, 0x08, 0x2a,
    0x86, 0x48, 0xce, 0x3d, 0x03, 0x01, 0x07, 0x03, 0x42, 0x00,
];
pub(super) const SPKI_LEN: usize = 91;
pub(super) const POINT_LEN: usize = 65;
/// AlgorithmIdentifier ecdsa-with-SHA256 (1.2.840.10045.4.3.2), sem parametros.
pub(super) const ECDSA_SHA256_ALGORITHM: [u8; 12] = [
    0x30, 0x0a, 0x06, 0x08, 0x2a, 0x86, 0x48, 0xce, 0x3d, 0x04, 0x03, 0x02,
];

#[derive(Debug, Clone, Copy, Eq, PartialEq)]
pub enum CsrError {
    /// Nao e um CSR na forma aceita.
    Malformed,
    /// Estruturalmente um CSR, mas com algoritmo/curva fora da lista (so ECDSA P-256).
    Unsupported,
    /// A assinatura nao e da chave publica do proprio pedido (sem prova de posse).
    BadSignature,
}

/// Chave publica P-256 provada pelo CSR.
#[derive(Debug, Clone, Eq, PartialEq)]
pub struct ParsedCsr {
    pub spki: [u8; SPKI_LEN],
    pub point: [u8; POINT_LEN],
}

impl ParsedCsr {
    pub fn spki_sha256(&self) -> [u8; 32] {
        sha256(&self.spki)
    }
}

pub fn spki_from_point(point: &[u8; POINT_LEN]) -> [u8; SPKI_LEN] {
    let mut spki = [0_u8; SPKI_LEN];
    spki[..P256_SPKI_PREFIX.len()].copy_from_slice(&P256_SPKI_PREFIX);
    spki[P256_SPKI_PREFIX.len()..].copy_from_slice(point);
    spki
}

/// Valida o SPKI de uma chave P-256 nao comprimida e devolve o ponto.
pub(super) fn point_from_spki(spki: &[u8]) -> Result<[u8; POINT_LEN], PkiError> {
    if spki.len() != SPKI_LEN || spki[..P256_SPKI_PREFIX.len()] != P256_SPKI_PREFIX {
        return Err(PkiError::Key);
    }
    let mut point = [0_u8; POINT_LEN];
    point.copy_from_slice(&spki[P256_SPKI_PREFIX.len()..]);
    if point[0] != 0x04 {
        return Err(PkiError::Key);
    }
    Ok(point)
}

pub fn parse_csr(der: &[u8]) -> Result<ParsedCsr, CsrError> {
    if der.len() > MAX_CSR_BYTES {
        return Err(CsrError::Malformed);
    }
    let malformed = |_: PkiError| CsrError::Malformed;
    let outer = single(der, TAG_SEQUENCE).map_err(malformed)?;
    let mut parts = Reader::new(outer.content);
    let info = parts.expect(TAG_SEQUENCE).map_err(malformed)?;
    let algorithm = parts.read().map_err(malformed)?;
    let signature = parts.expect(TAG_BIT_STRING).map_err(malformed)?;
    parts.finish().map_err(malformed)?;

    let mut fields = Reader::new(info.content);
    let version = fields.expect(TAG_INTEGER).map_err(malformed)?;
    if version.content != [0x00] {
        return Err(CsrError::Malformed);
    }
    let subject = fields.expect(TAG_SEQUENCE).map_err(malformed)?;
    well_formed_children(&subject).map_err(malformed)?;
    let spki = fields.expect(TAG_SEQUENCE).map_err(malformed)?;
    // attributes [0] IMPLICIT SET OF Attribute: estrutura conferida, conteudo ignorado.
    let attributes = fields.expect(0xa0).map_err(malformed)?;
    well_formed_children(&attributes).map_err(malformed)?;
    fields.finish().map_err(malformed)?;

    // Chave primeiro: RSA, P-384 e Ed25519 chegam aqui como `Unsupported`, nao `Malformed`.
    classify_spki(&spki)?;
    classify_algorithm(&algorithm)?;
    let point = point_from_spki(spki.raw).map_err(|_| CsrError::Malformed)?;

    if signature.content.first() != Some(&0x00) {
        return Err(CsrError::Malformed);
    }
    UnparsedPublicKey::new(&ECDSA_P256_SHA256_ASN1, &point)
        .verify(info.raw, &signature.content[1..])
        .map_err(|_| CsrError::BadSignature)?;

    let mut spki_bytes = [0_u8; SPKI_LEN];
    spki_bytes.copy_from_slice(spki.raw);
    Ok(ParsedCsr {
        spki: spki_bytes,
        point,
    })
}

/// Cada filho do elemento e um elemento DER inteiro e nada sobra.
fn well_formed_children(element: &Element<'_>) -> Result<(), PkiError> {
    let mut reader = Reader::new(element.content);
    while !reader.is_empty() {
        reader.read()?;
    }
    Ok(())
}

/// `SEQUENCE { SEQUENCE { OID, ... }, BIT STRING }` que nao e o P-256 aceito e `Unsupported`.
fn classify_spki(spki: &Element<'_>) -> Result<(), CsrError> {
    if spki.raw.len() == SPKI_LEN && spki.raw[..P256_SPKI_PREFIX.len()] == P256_SPKI_PREFIX {
        return Ok(());
    }
    let malformed = |_: PkiError| CsrError::Malformed;
    let mut reader = Reader::new(spki.content);
    let algorithm = reader.expect(TAG_SEQUENCE).map_err(malformed)?;
    Reader::new(algorithm.content)
        .expect(TAG_OID)
        .map_err(malformed)?;
    reader.expect(TAG_BIT_STRING).map_err(malformed)?;
    reader.finish().map_err(malformed)?;
    Err(CsrError::Unsupported)
}

fn classify_algorithm(algorithm: &Element<'_>) -> Result<(), CsrError> {
    if algorithm.raw == ECDSA_SHA256_ALGORITHM {
        return Ok(());
    }
    if algorithm.tag == TAG_SEQUENCE && Reader::new(algorithm.content).expect(TAG_OID).is_ok() {
        return Err(CsrError::Unsupported);
    }
    Err(CsrError::Malformed)
}

/// CSR assinado pela propria chave (usado por `pki init-intermediate`; o AGENT tem o seu).
pub(super) fn build_csr(
    key: &ring::signature::EcdsaKeyPair,
    subject_name: &[u8],
) -> Result<Vec<u8>, PkiError> {
    use ring::{rand::SystemRandom, signature::KeyPair};
    let point: [u8; POINT_LEN] = key
        .public_key()
        .as_ref()
        .try_into()
        .map_err(|_| PkiError::Key)?;
    let spki = spki_from_point(&point);
    let info = tlv(
        TAG_SEQUENCE,
        &[&[0x02, 0x01, 0x00], subject_name, &spki, &[0xa0, 0x00]],
    )?;
    let signature = key
        .sign(&SystemRandom::new(), &info)
        .map_err(|_| PkiError::Crypto)?;
    let mut bits = vec![0x00];
    bits.extend_from_slice(signature.as_ref());
    tlv(
        TAG_SEQUENCE,
        &[
            &info,
            &ECDSA_SHA256_ALGORITHM,
            &tlv(TAG_BIT_STRING, &[&bits])?,
        ],
    )
}

#[cfg(test)]
mod tests {
    use super::*;
    use ring::{
        rand::SystemRandom,
        signature::{ECDSA_P256_SHA256_ASN1_SIGNING, EcdsaKeyPair, KeyPair},
    };

    fn key() -> EcdsaKeyPair {
        let pkcs8 =
            EcdsaKeyPair::generate_pkcs8(&ECDSA_P256_SHA256_ASN1_SIGNING, &SystemRandom::new())
                .unwrap();
        EcdsaKeyPair::from_pkcs8(
            &ECDSA_P256_SHA256_ASN1_SIGNING,
            pkcs8.as_ref(),
            &SystemRandom::new(),
        )
        .unwrap()
    }

    fn name() -> Vec<u8> {
        super::super::cert::name_cn("agent:test").unwrap()
    }

    fn csr_der(key: &EcdsaKeyPair) -> Vec<u8> {
        build_csr(key, &name()).unwrap()
    }

    #[test]
    fn a_well_formed_p256_csr_yields_its_key() {
        let key = key();
        let parsed = parse_csr(&csr_der(&key)).unwrap();
        assert_eq!(parsed.point.as_slice(), key.public_key().as_ref());
        assert_eq!(parsed.spki, spki_from_point(&parsed.point));
        assert_eq!(parsed.spki_sha256(), sha256(&parsed.spki));
    }

    #[test]
    fn any_single_byte_change_is_refused() {
        let der = csr_der(&key());
        for index in 0..der.len() {
            let mut forged = der.clone();
            forged[index] ^= 0x01;
            assert!(parse_csr(&forged).is_err(), "byte {index} was accepted");
        }
    }

    #[test]
    fn truncation_extension_and_oversize_are_refused() {
        let der = csr_der(&key());
        for cut in 0..der.len() {
            assert!(parse_csr(&der[..cut]).is_err(), "truncated at {cut}");
        }
        let mut trailing = der.clone();
        trailing.push(0);
        assert_eq!(parse_csr(&trailing), Err(CsrError::Malformed));
        assert_eq!(
            parse_csr(&vec![0x30; MAX_CSR_BYTES + 1]),
            Err(CsrError::Malformed)
        );
    }

    #[test]
    fn a_signature_by_another_key_is_not_proof_of_possession() {
        let victim = key();
        let attacker = key();
        let honest = csr_der(&victim);
        let forged = csr_der(&attacker);
        // SPKI da vitima + assinatura do atacante sobre o corpo do atacante.
        let honest_info = single(&honest, TAG_SEQUENCE).unwrap();
        let mut honest_parts = Reader::new(honest_info.content);
        let info = honest_parts.expect(TAG_SEQUENCE).unwrap();
        let forged_outer = single(&forged, TAG_SEQUENCE).unwrap();
        let mut forged_parts = Reader::new(forged_outer.content);
        forged_parts.expect(TAG_SEQUENCE).unwrap();
        forged_parts.read().unwrap();
        let forged_signature = forged_parts.expect(TAG_BIT_STRING).unwrap();
        let mixed = tlv(
            TAG_SEQUENCE,
            &[info.raw, &ECDSA_SHA256_ALGORITHM, forged_signature.raw],
        )
        .unwrap();
        assert_eq!(parse_csr(&mixed), Err(CsrError::BadSignature));
    }

    #[test]
    fn requested_extensions_are_tolerated_and_ignored() {
        // attributes com um pedido de extensao (SAN) qualquer: aceito, sem efeito.
        let key = key();
        let extension_request = tlv(
            TAG_SEQUENCE,
            &[
                &[
                    0x06, 0x09, 0x2a, 0x86, 0x48, 0x86, 0xf7, 0x0d, 0x01, 0x09, 0x0e,
                ],
                &tlv(0x31, &[&tlv(TAG_SEQUENCE, &[b"\x30\x00"]).unwrap()]).unwrap(),
            ],
        )
        .unwrap();
        let attributes = tlv(0xa0, &[&extension_request]).unwrap();
        let point: [u8; POINT_LEN] = key.public_key().as_ref().try_into().unwrap();
        let info = tlv(
            TAG_SEQUENCE,
            &[&[2, 1, 0], &name(), &spki_from_point(&point), &attributes],
        )
        .unwrap();
        let signature = key.sign(&SystemRandom::new(), &info).unwrap();
        let mut bits = vec![0];
        bits.extend_from_slice(signature.as_ref());
        let der = tlv(
            TAG_SEQUENCE,
            &[
                &info,
                &ECDSA_SHA256_ALGORITHM,
                &tlv(TAG_BIT_STRING, &[&bits]).unwrap(),
            ],
        )
        .unwrap();
        assert_eq!(parse_csr(&der).unwrap().point, point);
    }

    /// RSA-2048 / P-384 / Ed25519 gerados com `openssl req` (ver `tests/agent_pki.rs`, que os
    /// exercita de ponta a ponta); aqui cobre a classificacao com SPKI sintetico.
    #[test]
    fn other_algorithms_are_unsupported_not_malformed() {
        let ed25519_spki = tlv(
            TAG_SEQUENCE,
            &[
                &tlv(TAG_SEQUENCE, &[&[0x06, 0x03, 0x2b, 0x65, 0x70]]).unwrap(),
                &tlv(TAG_BIT_STRING, &[&[0x00], &[7; 32]]).unwrap(),
            ],
        )
        .unwrap();
        let info = tlv(
            TAG_SEQUENCE,
            &[&[2, 1, 0], &name(), &ed25519_spki, &[0xa0, 0x00]],
        )
        .unwrap();
        let ed25519_alg = tlv(TAG_SEQUENCE, &[&[0x06, 0x03, 0x2b, 0x65, 0x70]]).unwrap();
        let der = tlv(
            TAG_SEQUENCE,
            &[
                &info,
                &ed25519_alg,
                &tlv(TAG_BIT_STRING, &[&[0x00], &[1; 64]]).unwrap(),
            ],
        )
        .unwrap();
        assert_eq!(parse_csr(&der), Err(CsrError::Unsupported));

        // P-256 com algoritmo de assinatura diferente (ecdsa-with-SHA384).
        let key = key();
        let good = csr_der(&key);
        let sha384 = [
            0x30, 0x0a, 0x06, 0x08, 0x2a, 0x86, 0x48, 0xce, 0x3d, 0x04, 0x03, 0x03,
        ];
        let position = good
            .windows(ECDSA_SHA256_ALGORITHM.len())
            .position(|window| window == ECDSA_SHA256_ALGORITHM)
            .unwrap();
        let mut other = good.clone();
        other[position..position + 12].copy_from_slice(&sha384);
        assert_eq!(parse_csr(&other), Err(CsrError::Unsupported));
    }

    #[test]
    fn version_and_non_der_lengths_are_refused() {
        let key = key();
        let point: [u8; POINT_LEN] = key.public_key().as_ref().try_into().unwrap();
        let build = |version: &[u8], attributes: &[u8]| {
            let info = tlv(
                TAG_SEQUENCE,
                &[version, &name(), &spki_from_point(&point), attributes],
            )
            .unwrap();
            let signature = key.sign(&SystemRandom::new(), &info).unwrap();
            let mut bits = vec![0];
            bits.extend_from_slice(signature.as_ref());
            tlv(
                TAG_SEQUENCE,
                &[
                    &info,
                    &ECDSA_SHA256_ALGORITHM,
                    &tlv(TAG_BIT_STRING, &[&bits]).unwrap(),
                ],
            )
            .unwrap()
        };
        assert!(parse_csr(&build(&[2, 1, 0], &[0xa0, 0x00])).is_ok());
        assert_eq!(
            parse_csr(&build(&[2, 1, 1], &[0xa0, 0x00])),
            Err(CsrError::Malformed)
        );
        // comprimento "longo" onde o curto bastaria
        assert_eq!(
            parse_csr(&build(&[2, 1, 0], &[0xa0, 0x81, 0x00])),
            Err(CsrError::Malformed)
        );
        // atributos ausentes
        assert_eq!(parse_csr(&build(&[2, 1, 0], &[])), Err(CsrError::Malformed));
    }

    #[test]
    fn compressed_or_off_curve_points_do_not_pass() {
        let key = key();
        let mut point: [u8; POINT_LEN] = key.public_key().as_ref().try_into().unwrap();
        point[0] = 0x02;
        assert_eq!(
            point_from_spki(&spki_from_point(&point)),
            Err(PkiError::Key)
        );
        // ponto fora da curva com prefixo 0x04: a verificacao da assinatura falha.
        let mut off_curve: [u8; POINT_LEN] = key.public_key().as_ref().try_into().unwrap();
        off_curve[64] ^= 0x01;
        let info = tlv(
            TAG_SEQUENCE,
            &[
                &[2, 1, 0],
                &name(),
                &spki_from_point(&off_curve),
                &[0xa0, 0x00],
            ],
        )
        .unwrap();
        let signature = key.sign(&SystemRandom::new(), &info).unwrap();
        let mut bits = vec![0];
        bits.extend_from_slice(signature.as_ref());
        let der = tlv(
            TAG_SEQUENCE,
            &[
                &info,
                &ECDSA_SHA256_ALGORITHM,
                &tlv(TAG_BIT_STRING, &[&bits]).unwrap(),
            ],
        )
        .unwrap();
        assert_eq!(parse_csr(&der), Err(CsrError::BadSignature));
    }
}
