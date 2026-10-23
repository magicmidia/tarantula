//! Montagem e leitura minima dos certificados da PKI do AGENT (PKI-AGENT.md §2 e §3).
//!
//! Tres perfis, todos ECDSA P-256 / SHA-256 e assinados sobre os bytes exatos do
//! `TBSCertificate`: raiz (CA), intermediaria restrita (CA, pathlen 0, so clientAuth) e folha do
//! AGENT (assunto, SAN, KU e EKU definidos aqui, nunca copiados do CSR). O `issuer` e sempre a
//! COPIA DOS BYTES do `subject` do emissor.
//!
//! `parse` le apenas o que este modulo produz (e o que `openssl` produz com os mesmos algoritmos
//! para os testes); nao e um parser X.509 geral.

use ring::{
    rand::{SecureRandom, SystemRandom},
    signature::{ECDSA_P256_SHA256_ASN1, EcdsaKeyPair, KeyPair, UnparsedPublicKey},
};

use super::{
    PkiError,
    csr::{ECDSA_SHA256_ALGORITHM, POINT_LEN, point_from_spki},
    der::{
        Element, Reader, TAG_BIT_STRING, TAG_BOOLEAN, TAG_OCTET_STRING, TAG_OID, TAG_SEQUENCE,
        TAG_SET, TAG_UTF8_STRING, parse_time, positive_integer, single, small_integer, tlv,
        utc_time,
    },
    sha256,
};

// OIDs (conteudo ja com tag e comprimento).
const OID_COMMON_NAME: [u8; 5] = [0x06, 0x03, 0x55, 0x04, 0x03];
const OID_BASIC_CONSTRAINTS: [u8; 5] = [0x06, 0x03, 0x55, 0x1d, 0x13];
const OID_KEY_USAGE: [u8; 5] = [0x06, 0x03, 0x55, 0x1d, 0x0f];
const OID_EXT_KEY_USAGE: [u8; 5] = [0x06, 0x03, 0x55, 0x1d, 0x25];
const OID_SUBJECT_ALT_NAME: [u8; 5] = [0x06, 0x03, 0x55, 0x1d, 0x11];
const OID_SUBJECT_KEY_ID: [u8; 5] = [0x06, 0x03, 0x55, 0x1d, 0x0e];
const OID_AUTHORITY_KEY_ID: [u8; 5] = [0x06, 0x03, 0x55, 0x1d, 0x23];
/// id-kp-clientAuth 1.3.6.1.5.5.7.3.2
const OID_CLIENT_AUTH: [u8; 10] = [0x06, 0x08, 0x2b, 0x06, 0x01, 0x05, 0x05, 0x07, 0x03, 0x02];
/// id-kp-serverAuth 1.3.6.1.5.5.7.3.1 (so para o perfil fora do padrao dos testes).
const OID_SERVER_AUTH: [u8; 10] = [0x06, 0x08, 0x2b, 0x06, 0x01, 0x05, 0x05, 0x07, 0x03, 0x01];

const KEY_USAGE_DIGITAL_SIGNATURE: u8 = 0x80;
const KEY_USAGE_KEY_CERT_SIGN: u8 = 0x04;
const KEY_USAGE_CRL_SIGN: u8 = 0x02;

pub const SERIAL_LEN: usize = 16;
pub const KEY_ID_LEN: usize = 20;

pub const ROOT_COMMON_NAME: &str = "Tarantula Root CA";
pub const INTERMEDIATE_COMMON_NAME: &str = "Tarantula Agent Issuing CA";

pub enum Profile<'a> {
    Root,
    /// CA restrita a certificados de cliente de AGENT: pathlen 0.
    Intermediate,
    /// CA FORA do perfil restrito, para provar que a importacao e o verificador a recusam
    /// (pathlen diferente de 0 / sem pathlen, EKU extra). Nunca usada para emitir de verdade.
    IntermediateOffProfile {
        path_len: Option<u8>,
        extra_server_auth: bool,
    },
    AgentLeaf {
        agent_id: &'a [u8; 16],
    },
}

pub struct Tbs<'a> {
    pub serial: &'a [u8; SERIAL_LEN],
    /// `Name` do emissor (bytes do `subject` do certificado emissor).
    pub issuer_name: &'a [u8],
    pub subject_name: &'a [u8],
    pub not_before: i64,
    pub not_after: i64,
    pub point: &'a [u8; POINT_LEN],
    pub authority_key_id: Option<[u8; KEY_ID_LEN]>,
}

/// Identificador da chave: primeiros 20 bytes do SHA-256 do ponto publico (RFC 5280 §4.2.1.2,
/// metodo alternativo: o SHA-1 fica de fora).
pub fn key_id(point: &[u8; POINT_LEN]) -> [u8; KEY_ID_LEN] {
    let mut id = [0_u8; KEY_ID_LEN];
    id.copy_from_slice(&sha256(point)[..KEY_ID_LEN]);
    id
}

/// `Name` com um unico `commonName` (UTF8String) -- so ASCII imprimivel simples.
pub fn name_cn(common_name: &str) -> Result<Vec<u8>, PkiError> {
    if common_name.is_empty()
        || common_name.len() > 64
        || !common_name
            .bytes()
            .all(|byte| byte.is_ascii_alphanumeric() || b" -_:.".contains(&byte))
    {
        return Err(PkiError::Der);
    }
    let attribute = tlv(
        TAG_SEQUENCE,
        &[
            &OID_COMMON_NAME,
            &tlv(TAG_UTF8_STRING, &[common_name.as_bytes()])?,
        ],
    )?;
    tlv(TAG_SEQUENCE, &[&tlv(TAG_SET, &[&attribute])?])
}

/// UUID textual (8-4-4-4-12) dos 16 bytes do identificador do AGENT.
pub fn agent_uuid(agent_id: &[u8; 16]) -> String {
    let hex = super::hex(agent_id);
    format!(
        "{}-{}-{}-{}-{}",
        &hex[0..8],
        &hex[8..12],
        &hex[12..16],
        &hex[16..20],
        &hex[20..32]
    )
}

pub fn agent_uri(agent_id: &[u8; 16]) -> String {
    format!("urn:tarantula:agent:{}", agent_uuid(agent_id))
}

pub fn agent_subject_name(agent_id: &[u8; 16]) -> Result<Vec<u8>, PkiError> {
    name_cn(&format!("agent:{}", agent_uuid(agent_id)))
}

fn extension(oid: &[u8], critical: bool, value: &[u8]) -> Result<Vec<u8>, PkiError> {
    let value = tlv(TAG_OCTET_STRING, &[value])?;
    if critical {
        tlv(TAG_SEQUENCE, &[oid, &tlv(TAG_BOOLEAN, &[&[0xff]])?, &value])
    } else {
        tlv(TAG_SEQUENCE, &[oid, &value])
    }
}

fn key_usage(bits: u8) -> Result<Vec<u8>, PkiError> {
    // BIT STRING com os bits nao usados da ultima parte: contamos os zeros finais.
    let unused = bits.trailing_zeros().min(7) as u8;
    tlv(TAG_BIT_STRING, &[&[unused, bits]])
}

fn extensions(profile: &Profile<'_>, tbs: &Tbs<'_>) -> Result<Vec<u8>, PkiError> {
    let mut list = Vec::new();
    match profile {
        Profile::Root => {
            // CA:TRUE, sem pathlen (a unica CA abaixo e a intermediaria).
            list.push(extension(
                &OID_BASIC_CONSTRAINTS,
                true,
                &tlv(TAG_SEQUENCE, &[&tlv(TAG_BOOLEAN, &[&[0xff]])?])?,
            )?);
            list.push(extension(
                &OID_KEY_USAGE,
                true,
                &key_usage(KEY_USAGE_KEY_CERT_SIGN | KEY_USAGE_CRL_SIGN)?,
            )?);
        }
        Profile::Intermediate
        | Profile::IntermediateOffProfile {
            path_len: _,
            extra_server_auth: _,
        } => {
            let (path_len, extra_server_auth) = match profile {
                Profile::IntermediateOffProfile {
                    path_len,
                    extra_server_auth,
                } => (*path_len, *extra_server_auth),
                _ => (Some(0), false),
            };
            let flag = tlv(TAG_BOOLEAN, &[&[0xff]])?;
            let constraints = match path_len {
                Some(length) => tlv(TAG_SEQUENCE, &[&flag, &small_integer(length)?])?,
                None => tlv(TAG_SEQUENCE, &[&flag])?,
            };
            list.push(extension(&OID_BASIC_CONSTRAINTS, true, &constraints)?);
            list.push(extension(
                &OID_KEY_USAGE,
                true,
                &key_usage(KEY_USAGE_KEY_CERT_SIGN)?,
            )?);
            let usages = if extra_server_auth {
                tlv(TAG_SEQUENCE, &[&OID_CLIENT_AUTH, &OID_SERVER_AUTH])?
            } else {
                tlv(TAG_SEQUENCE, &[&OID_CLIENT_AUTH])?
            };
            list.push(extension(&OID_EXT_KEY_USAGE, false, &usages)?);
        }
        Profile::AgentLeaf { agent_id } => {
            // CA:FALSE e o valor padrao: SEQUENCE vazia.
            list.push(extension(&OID_BASIC_CONSTRAINTS, true, &[0x30, 0x00])?);
            list.push(extension(
                &OID_KEY_USAGE,
                true,
                &key_usage(KEY_USAGE_DIGITAL_SIGNATURE)?,
            )?);
            list.push(extension(
                &OID_EXT_KEY_USAGE,
                false,
                &tlv(TAG_SEQUENCE, &[&OID_CLIENT_AUTH])?,
            )?);
            // SAN: uniformResourceIdentifier [6] IA5String.
            let uri = agent_uri(agent_id);
            list.push(extension(
                &OID_SUBJECT_ALT_NAME,
                false,
                &tlv(TAG_SEQUENCE, &[&tlv(0x86, &[uri.as_bytes()])?])?,
            )?);
        }
    }
    list.push(extension(
        &OID_SUBJECT_KEY_ID,
        false,
        &tlv(TAG_OCTET_STRING, &[&key_id(tbs.point)])?,
    )?);
    if let Some(authority) = tbs.authority_key_id {
        list.push(extension(
            &OID_AUTHORITY_KEY_ID,
            false,
            &tlv(TAG_SEQUENCE, &[&tlv(0x80, &[&authority])?])?,
        )?);
    }
    let parts: Vec<&[u8]> = list.iter().map(Vec::as_slice).collect();
    tlv(0xa3, &[&tlv(TAG_SEQUENCE, &parts)?])
}

/// Monta e assina o certificado. A assinatura cobre os bytes exatos do TBS escritos aqui.
pub fn build(
    profile: &Profile<'_>,
    tbs: &Tbs<'_>,
    signer: &EcdsaKeyPair,
) -> Result<Vec<u8>, PkiError> {
    if tbs.not_after <= tbs.not_before || tbs.serial.iter().all(|byte| *byte == 0) {
        return Err(PkiError::Der);
    }
    let spki = super::csr::spki_from_point(tbs.point);
    let validity = tlv(
        TAG_SEQUENCE,
        &[&utc_time(tbs.not_before)?, &utc_time(tbs.not_after)?],
    )?;
    let tbs_der = tlv(
        TAG_SEQUENCE,
        &[
            &[0xa0, 0x03, 0x02, 0x01, 0x02],
            &positive_integer(tbs.serial)?,
            &ECDSA_SHA256_ALGORITHM,
            tbs.issuer_name,
            &validity,
            tbs.subject_name,
            &spki,
            &extensions(profile, tbs)?,
        ],
    )?;
    let signature = signer
        .sign(&SystemRandom::new(), &tbs_der)
        .map_err(|_| PkiError::Crypto)?;
    let mut bits = vec![0x00];
    bits.extend_from_slice(signature.as_ref());
    tlv(
        TAG_SEQUENCE,
        &[
            &tbs_der,
            &ECDSA_SHA256_ALGORITHM,
            &tlv(TAG_BIT_STRING, &[&bits])?,
        ],
    )
}

pub fn random_serial() -> Result<[u8; SERIAL_LEN], PkiError> {
    let mut serial = [0_u8; SERIAL_LEN];
    loop {
        SystemRandom::new()
            .fill(&mut serial)
            .map_err(|_| PkiError::Crypto)?;
        if serial.iter().any(|byte| *byte != 0) {
            return Ok(serial);
        }
    }
}

// ---- leitura ----------------------------------------------------------------------------------

#[derive(Debug, Clone, Eq, PartialEq)]
pub struct BasicConstraints {
    pub critical: bool,
    pub ca: bool,
    pub path_len: Option<u8>,
}

pub struct ParsedCert<'a> {
    pub tbs_raw: &'a [u8],
    pub signature: &'a [u8],
    pub issuer_raw: &'a [u8],
    pub subject_raw: &'a [u8],
    pub serial: &'a [u8],
    pub not_before: i64,
    pub not_after: i64,
    pub point: [u8; POINT_LEN],
    pub basic_constraints: Option<BasicConstraints>,
    /// (critical, primeiro octeto dos bits de uso)
    pub key_usage: Option<(bool, u8)>,
    /// Lista completa dos OIDs (conteudo sem tag) da extensao EKU.
    pub extended_key_usage: Option<Vec<Vec<u8>>>,
    pub subject_key_id: Option<[u8; KEY_ID_LEN]>,
    pub authority_key_id: Option<[u8; KEY_ID_LEN]>,
}

impl ParsedCert<'_> {
    pub fn is_client_auth_only(&self) -> bool {
        self.extended_key_usage
            .as_ref()
            .is_some_and(|list| list.len() == 1 && list[0] == OID_CLIENT_AUTH[2..])
    }

    pub fn has_key_cert_sign(&self) -> bool {
        self.key_usage
            .is_some_and(|(_, bits)| bits & KEY_USAGE_KEY_CERT_SIGN != 0)
    }
}

fn key_id_of(content: &[u8]) -> Result<[u8; KEY_ID_LEN], PkiError> {
    content.try_into().map_err(|_| PkiError::Der)
}

/// Le um certificado com os algoritmos deste modulo. Extensao critica desconhecida, duplicada ou
/// mal formada, versao diferente de v3, algoritmo diferente ou bytes sobrando sao recusados.
pub fn parse(der: &[u8]) -> Result<ParsedCert<'_>, PkiError> {
    let outer = single(der, TAG_SEQUENCE)?;
    let mut parts = Reader::new(outer.content);
    let tbs = parts.expect(TAG_SEQUENCE)?;
    let algorithm = parts.read()?;
    let signature = parts.expect(TAG_BIT_STRING)?;
    parts.finish()?;
    if algorithm.raw != ECDSA_SHA256_ALGORITHM || signature.content.first() != Some(&0x00) {
        return Err(PkiError::Key);
    }

    let mut fields = Reader::new(tbs.content);
    if fields.read()?.raw != [0xa0, 0x03, 0x02, 0x01, 0x02] {
        return Err(PkiError::Der);
    }
    let serial = fields.expect(0x02)?.content;
    if serial.is_empty()
        || serial.len() > 20
        || serial[0] & 0x80 != 0
        || (serial[0] == 0 && (serial.len() == 1 || serial[1] & 0x80 == 0))
    {
        return Err(PkiError::Der);
    }
    if fields.read()?.raw != ECDSA_SHA256_ALGORITHM {
        return Err(PkiError::Key);
    }
    let issuer = fields.expect(TAG_SEQUENCE)?;
    let validity = fields.expect(TAG_SEQUENCE)?;
    let subject = fields.expect(TAG_SEQUENCE)?;
    let spki = fields.expect(TAG_SEQUENCE)?;
    let mut times = Reader::new(validity.content);
    let not_before = parse_time(&times.read()?)?;
    let not_after = parse_time(&times.read()?)?;
    times.finish()?;
    let point = point_from_spki(spki.raw)?;

    let mut parsed = ParsedCert {
        tbs_raw: tbs.raw,
        signature: &signature.content[1..],
        issuer_raw: issuer.raw,
        subject_raw: subject.raw,
        serial,
        not_before,
        not_after,
        point,
        basic_constraints: None,
        key_usage: None,
        extended_key_usage: None,
        subject_key_id: None,
        authority_key_id: None,
    };
    if !fields.is_empty() {
        let wrapper = fields.expect(0xa3)?;
        fields.finish()?;
        let list = single(wrapper.content, TAG_SEQUENCE)?;
        let mut seen: Vec<&[u8]> = Vec::new();
        let mut reader = Reader::new(list.content);
        while !reader.is_empty() {
            let item = reader.expect(TAG_SEQUENCE)?;
            let mut item_parts = Reader::new(item.content);
            let oid = item_parts.expect(TAG_OID)?;
            if seen.contains(&oid.content) {
                return Err(PkiError::Der);
            }
            seen.push(oid.content);
            let mut next = item_parts.read()?;
            let critical = if next.tag == TAG_BOOLEAN {
                if next.content != [0xff] {
                    return Err(PkiError::Der);
                }
                next = item_parts.read()?;
                true
            } else {
                false
            };
            if next.tag != TAG_OCTET_STRING {
                return Err(PkiError::Der);
            }
            item_parts.finish()?;
            apply_extension(&mut parsed, oid.raw, critical, next.content)?;
        }
    }
    Ok(parsed)
}

fn apply_extension(
    parsed: &mut ParsedCert<'_>,
    oid: &[u8],
    critical: bool,
    value: &[u8],
) -> Result<(), PkiError> {
    if oid == OID_BASIC_CONSTRAINTS {
        let body = single(value, TAG_SEQUENCE)?;
        let mut reader = Reader::new(body.content);
        let mut ca = false;
        let mut path_len = None;
        if !reader.is_empty() {
            let mut item = reader.read()?;
            if item.tag == TAG_BOOLEAN {
                if item.content != [0xff] {
                    return Err(PkiError::Der);
                }
                ca = true;
                if reader.is_empty() {
                    parsed.basic_constraints = Some(BasicConstraints {
                        critical,
                        ca,
                        path_len,
                    });
                    return Ok(());
                }
                item = reader.read()?;
            }
            if item.tag != 0x02 || item.content.len() != 1 || item.content[0] > 127 {
                return Err(PkiError::Der);
            }
            path_len = Some(item.content[0]);
            reader.finish()?;
        }
        parsed.basic_constraints = Some(BasicConstraints {
            critical,
            ca,
            path_len,
        });
    } else if oid == OID_KEY_USAGE {
        let bits = single(value, TAG_BIT_STRING)?;
        if bits.content.len() < 2 || bits.content.len() > 3 || bits.content[0] > 7 {
            return Err(PkiError::Der);
        }
        parsed.key_usage = Some((critical, bits.content[1]));
    } else if oid == OID_EXT_KEY_USAGE {
        let list = single(value, TAG_SEQUENCE)?;
        let mut reader = Reader::new(list.content);
        let mut oids = Vec::new();
        while !reader.is_empty() {
            oids.push(reader.expect(TAG_OID)?.content.to_vec());
        }
        parsed.extended_key_usage = Some(oids);
    } else if oid == OID_SUBJECT_KEY_ID {
        parsed.subject_key_id = Some(key_id_of(single(value, TAG_OCTET_STRING)?.content)?);
    } else if oid == OID_AUTHORITY_KEY_ID {
        let body = single(value, TAG_SEQUENCE)?;
        let mut reader = Reader::new(body.content);
        let id: Element<'_> = reader.expect(0x80)?;
        reader.finish()?;
        parsed.authority_key_id = Some(key_id_of(id.content)?);
    } else if oid != OID_SUBJECT_ALT_NAME && critical {
        // Extensao critica que este modulo nao entende: nunca aceita em silencio (RFC 5280).
        return Err(PkiError::Profile);
    }
    Ok(())
}

/// Confere a assinatura de `cert` com a chave do emissor.
pub fn verify_signature(
    cert: &ParsedCert<'_>,
    issuer_point: &[u8; POINT_LEN],
) -> Result<(), PkiError> {
    UnparsedPublicKey::new(&ECDSA_P256_SHA256_ASN1, issuer_point)
        .verify(cert.tbs_raw, cert.signature)
        .map_err(|_| PkiError::Chain)
}

pub fn signer_from_pkcs8(pkcs8: &[u8]) -> Result<EcdsaKeyPair, PkiError> {
    EcdsaKeyPair::from_pkcs8(
        &ring::signature::ECDSA_P256_SHA256_ASN1_SIGNING,
        pkcs8,
        &SystemRandom::new(),
    )
    .map_err(|_| PkiError::Key)
}

pub fn public_point(key: &EcdsaKeyPair) -> Result<[u8; POINT_LEN], PkiError> {
    key.public_key()
        .as_ref()
        .try_into()
        .map_err(|_| PkiError::Key)
}

#[cfg(test)]
mod tests {
    use super::*;
    use ring::signature::ECDSA_P256_SHA256_ASN1_SIGNING;

    pub(crate) fn new_key() -> EcdsaKeyPair {
        let pkcs8 =
            EcdsaKeyPair::generate_pkcs8(&ECDSA_P256_SHA256_ASN1_SIGNING, &SystemRandom::new())
                .unwrap();
        signer_from_pkcs8(pkcs8.as_ref()).unwrap()
    }

    const NOW: i64 = 1_792_713_600;

    #[test]
    fn a_built_certificate_parses_back_with_the_requested_profile() {
        let root = new_key();
        let root_point = public_point(&root).unwrap();
        let name = name_cn(ROOT_COMMON_NAME).unwrap();
        let serial = random_serial().unwrap();
        let der = build(
            &Profile::Root,
            &Tbs {
                serial: &serial,
                issuer_name: &name,
                subject_name: &name,
                not_before: NOW,
                not_after: NOW + 10 * 365 * 86_400,
                point: &root_point,
                authority_key_id: None,
            },
            &root,
        )
        .unwrap();
        let parsed = parse(&der).unwrap();
        assert_eq!(parsed.issuer_raw, name);
        assert_eq!(parsed.subject_raw, name);
        assert_eq!(parsed.not_before, NOW);
        assert_eq!(parsed.point, root_point);
        assert_eq!(
            parsed.basic_constraints,
            Some(BasicConstraints {
                critical: true,
                ca: true,
                path_len: None
            })
        );
        assert!(parsed.has_key_cert_sign());
        assert_eq!(parsed.subject_key_id, Some(key_id(&root_point)));
        verify_signature(&parsed, &root_point).unwrap();
        // outra chave nao valida a assinatura
        let other = public_point(&new_key()).unwrap();
        assert_eq!(verify_signature(&parsed, &other), Err(PkiError::Chain));
    }

    #[test]
    fn the_serial_is_minimal_positive_even_with_leading_zero_or_high_bit() {
        let key = new_key();
        let point = public_point(&key).unwrap();
        let name = name_cn("x").unwrap();
        for serial in [
            [
                0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00,
                0x00, 0x01,
            ],
            [0xff; 16],
            [0x7f; 16],
            [0x00, 0x80, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 1],
        ] {
            let der = build(
                &Profile::Root,
                &Tbs {
                    serial: &serial,
                    issuer_name: &name,
                    subject_name: &name,
                    not_before: NOW,
                    not_after: NOW + 1000,
                    point: &point,
                    authority_key_id: None,
                },
                &key,
            )
            .unwrap();
            let parsed = parse(&der).unwrap();
            assert_eq!(parsed.serial[0] & 0x80, 0, "{serial:02x?}");
        }
        let zero = [0_u8; 16];
        assert!(
            build(
                &Profile::Root,
                &Tbs {
                    serial: &zero,
                    issuer_name: &name,
                    subject_name: &name,
                    not_before: NOW,
                    not_after: NOW + 1000,
                    point: &point,
                    authority_key_id: None,
                },
                &key,
            )
            .is_err()
        );
    }

    #[test]
    fn the_agent_name_and_uri_come_from_the_identifier_only() {
        let id: [u8; 16] = [
            0x01, 0x23, 0x45, 0x67, 0x89, 0xab, 0xcd, 0xef, 0x01, 0x23, 0x45, 0x67, 0x89, 0xab,
            0xcd, 0xef,
        ];
        assert_eq!(agent_uuid(&id), "01234567-89ab-cdef-0123-456789abcdef");
        assert_eq!(
            agent_uri(&id),
            "urn:tarantula:agent:01234567-89ab-cdef-0123-456789abcdef"
        );
        assert!(name_cn("bad\u{e9}").is_err());
        assert!(name_cn("").is_err());
    }
}
