//! 02-T10 (revisao do Senior, M1 e BAIXA 3): a validacao ESTRITA da resposta do `enroll`
//! (`validate_enrollment_chain`: folha + intermediaria e nomes do AGENT) e os mutantes provaveis
//! de `is_client_leaf`/`signed_by` que a suite estrutural (`enroll_chain.rs`) nao distingue.

use tarantula_agent::{
    csr,
    identity::{IdentityError, validate_chain, validate_enrollment_chain},
};

mod enroll_support;
use enroll_support::{Hierarchy, LeafKind, pem_der};

const AGENT: [u8; 16] = [
    0x01, 0x23, 0x45, 0x67, 0x89, 0xab, 0xcd, 0xef, 0x01, 0x23, 0x45, 0x67, 0x89, 0xab, 0xcd, 0xef,
];

fn csr_pem() -> String {
    let pkcs8 = csr::generate_pkcs8().unwrap();
    let der = csr::build_csr_der(&pkcs8, "agent:chain").unwrap();
    String::from_utf8(csr::pem_encode("CERTIFICATE REQUEST", &der).to_vec()).unwrap()
}

fn invalid(result: Result<impl std::fmt::Debug, IdentityError>) {
    assert!(
        matches!(result, Err(IdentityError::InvalidCertificate)),
        "{result:?}"
    );
}

#[test]
fn the_enrollment_chain_needs_the_intermediate_and_a_leaf_naming_this_agent() {
    let h = Hierarchy::new("enrollment");
    let uuid = enroll_support::agent_uuid(&AGENT);
    let good = h.issue_for_agent(&csr_pem(), "good", LeafKind::Client, &AGENT);
    let chain = h.chain(&good);
    let ok = validate_enrollment_chain(&chain, &AGENT).unwrap();
    assert_eq!(ok, validate_chain(&chain, None).unwrap());
    // a raiz pode vir no fim
    assert!(validate_enrollment_chain(&[chain.clone(), h.root_pem()].concat(), &AGENT).is_ok());

    // folha sozinha: sem intermediaria nao ha encadeamento a conferir
    invalid(validate_enrollment_chain(&good, &AGENT));
    assert!(
        validate_chain(&good, None).is_ok(),
        "so a validacao estrutural generica a aceita"
    );

    let named = |stem: &str, subject: Option<&str>, san: Option<&str>| {
        h.chain(&h.issue_named(&csr_pem(), stem, LeafKind::Client, subject, san))
    };
    let cn = format!("/CN=agent:{uuid}");
    let uri = format!("URI:urn:tarantula:agent:{uuid}");
    let mut other = AGENT;
    other[15] ^= 0x01;
    let other_uuid = enroll_support::agent_uuid(&other);
    for (label, chain) in [
        (
            "leaf of another agent",
            h.chain(&h.issue_for_agent(&csr_pem(), "other", LeafKind::Client, &other)),
        ),
        ("no SAN", named("nosan", Some(&cn), None)),
        (
            "SAN of another agent",
            named(
                "othersan",
                Some(&cn),
                Some(&format!("URI:urn:tarantula:agent:{other_uuid}")),
            ),
        ),
        (
            "CN of another agent",
            named(
                "othercn",
                Some(&format!("/CN=agent:{other_uuid}")),
                Some(&uri),
            ),
        ),
        (
            "undashed identifier",
            named(
                "undashed",
                Some(&format!("/CN=agent:{}", uuid.replace('-', ""))),
                Some(&uri),
            ),
        ),
        (
            "extra SAN entry",
            named(
                "extrasan",
                Some(&cn),
                Some(&format!("{uri},DNS:evil.example")),
            ),
        ),
        (
            "DNS SAN instead of URI",
            named("dnssan", Some(&cn), Some("DNS:agent.example")),
        ),
        (
            "extra subject attribute",
            named("extracn", Some(&format!("/O=Evil{cn}")), Some(&uri)),
        ),
        ("no CN", named("nocn", Some("/O=Evil"), Some(&uri))),
    ] {
        assert!(
            matches!(
                validate_enrollment_chain(&chain, &AGENT),
                Err(IdentityError::InvalidCertificate)
            ),
            "{label}"
        );
    }
}

#[test]
fn the_leaf_key_usage_and_basic_constraints_are_enforced() {
    let h = Hierarchy::new("usage");
    // keyUsage declarado sem a assinatura digital
    let leaf = h.issue(&csr_pem(), "kuleaf", LeafKind::NoDigitalSignature);
    invalid(validate_chain(&h.chain(&leaf), None));
    // basicConstraints duplicado: a extensao keyUsage passa a ter o OID de basicConstraints
    // (mesmo tamanho) e a folha e re-assinada pela intermediaria, entao a assinatura confere;
    // so a recusa de extensao duplicada a barra.
    let leaf = h.issue(&csr_pem(), "dupbc", LeafKind::Client);
    let key_usage_oid = [0x06, 0x03, 0x55, 0x1d, 0x0f];
    let basic_constraints_oid = [0x06, 0x03, 0x55, 0x1d, 0x13];
    let dup = resigned(&h, &leaf, |tbs| {
        let at = tbs
            .windows(key_usage_oid.len())
            .position(|part| part == key_usage_oid)
            .unwrap();
        tbs[at..at + 5].copy_from_slice(&basic_constraints_oid);
    });
    invalid(validate_chain(&h.chain(&dup), None));
    // controle: a re-assinatura sem alteracao passa
    assert!(validate_chain(&h.chain(&resigned(&h, &leaf, |_| {})), None).is_ok());
}

fn der_len(length: usize) -> Vec<u8> {
    match length {
        0..=127 => vec![length as u8],
        128..=255 => vec![0x81, length as u8],
        _ => vec![0x82, (length >> 8) as u8, length as u8],
    }
}

/// Aplica `edit` ao `TBSCertificate` (mesmo tamanho) e RE-ASSINA com a chave da intermediaria,
/// mantendo o algoritmo externo: a assinatura da folha editada confere.
fn resigned(h: &Hierarchy, leaf_pem: &[u8], edit: impl FnOnce(&mut Vec<u8>)) -> Vec<u8> {
    use ring::{
        rand::SystemRandom,
        signature::{ECDSA_P256_SHA256_ASN1_SIGNING, EcdsaKeyPair},
    };
    let der = pem_der(leaf_pem);
    let (_, certificate) = x509_parser::parse_x509_certificate(&der).unwrap();
    let tbs = certificate.tbs_certificate.as_ref().to_vec();
    let mut changed = tbs.clone();
    edit(&mut changed);
    assert_eq!(changed.len(), tbs.len());
    let start = der
        .windows(tbs.len())
        .position(|part| part == tbs.as_slice())
        .unwrap();
    let algorithm = der[start + tbs.len()..start + tbs.len() + 12].to_vec();
    let rng = SystemRandom::new();
    let key =
        EcdsaKeyPair::from_pkcs8(&ECDSA_P256_SHA256_ASN1_SIGNING, &h.inter_pkcs8(), &rng).unwrap();
    let signature = key.sign(&rng, &changed).unwrap();
    let mut bits = vec![0x00];
    bits.extend_from_slice(signature.as_ref());
    let mut body = changed;
    body.extend_from_slice(&algorithm);
    body.push(0x03);
    body.extend_from_slice(&der_len(bits.len()));
    body.extend_from_slice(&bits);
    let mut crafted = vec![0x30];
    crafted.extend_from_slice(&der_len(body.len()));
    crafted.extend_from_slice(&body);
    csr::pem_encode("CERTIFICATE", &crafted).to_vec()
}

#[test]
fn the_two_signature_algorithm_fields_must_agree_even_when_the_signature_verifies() {
    let h = Hierarchy::new("alg");
    let leaf = h.issue(&csr_pem(), "algleaf", LeafKind::Client);
    // `TBSCertificate.signature` passa a ecdsa-with-SHA384 (1.2.840.10045.4.3.3); o externo segue SHA-256
    let oid = [0x06, 0x08, 0x2a, 0x86, 0x48, 0xce, 0x3d, 0x04, 0x03, 0x02];
    let crafted = resigned(&h, &leaf, |tbs| {
        let at = tbs.windows(oid.len()).position(|part| part == oid).unwrap();
        tbs[at + oid.len() - 1] = 0x03;
    });
    // controle: a folha original (sem divergencia) passa na mesma cadeia
    assert!(validate_chain(&h.chain(&leaf), None).is_ok());
    invalid(validate_chain(&h.chain(&crafted), None));
}
