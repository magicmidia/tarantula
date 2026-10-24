//! 02-T10 (B4): a cadeia devolvida pelo SERVER e validada localmente ANTES de instalar e de
//! descartar a chave pendente. PKI descartavel via `openssl`; cada caso negativo e uma cadeia
//! que o SERVER real nunca emitiria, mas que um SERVER defeituoso ou hostil poderia devolver.

use tarantula_agent::{
    csr,
    identity::{IdentityError, IdentityState, IdentityStore, validate_chain},
    key_provider::MasterKeyProvider,
};
use zeroize::Zeroizing;

mod enroll_support;
use enroll_support::{Hierarchy, LeafKind, pem_der};

fn csr_pem() -> String {
    let pkcs8 = csr::generate_pkcs8().unwrap();
    let der = csr::build_csr_der(&pkcs8, "agent:chain").unwrap();
    String::from_utf8(csr::pem_encode("CERTIFICATE REQUEST", &der).to_vec()).unwrap()
}

fn tampered(pem: &[u8]) -> Vec<u8> {
    let mut der = pem_der(pem);
    let last = der.len() - 1;
    der[last] ^= 0x01; // ultimo byte da assinatura
    csr::pem_encode("CERTIFICATE", &der).to_vec()
}

fn invalid(result: Result<impl std::fmt::Debug, IdentityError>) {
    assert!(
        matches!(result, Err(IdentityError::InvalidCertificate)),
        "{result:?}"
    );
}

#[test]
fn a_well_formed_chain_passes_with_and_without_the_expected_root() {
    let h = Hierarchy::new("good");
    let leaf = h.issue(&csr_pem(), "leaf", LeafKind::Client);
    let chain = h.chain(&leaf);
    let anchor = h.root_der();
    let plain = validate_chain(&chain, None).unwrap();
    assert_eq!(validate_chain(&chain, Some(&anchor)).unwrap(), plain);
    // A raiz pode vir junto: a cadeia termina nela mesma.
    let with_root = [chain.clone(), h.root_pem()].concat();
    assert_eq!(validate_chain(&with_root, Some(&anchor)).unwrap(), plain);
    assert_eq!(validate_chain(&with_root, None).unwrap(), plain);
    // A validacao ESTRUTURAL generica aceita a folha sozinha (sem ancora nao ha o que
    // verificar alem dela); o `enroll` NAO: usa `validate_enrollment_chain` (testes abaixo).
    assert!(validate_chain(&leaf, None).is_ok());
    invalid(validate_chain(&leaf, Some(&anchor)));
}

#[test]
fn links_out_of_order_or_missing_are_refused() {
    let h = Hierarchy::new("order");
    let leaf = h.issue(&csr_pem(), "leaf", LeafKind::Client);
    let inter = h.inter_pem();
    let root = h.root_pem();
    // intermediaria primeiro: o primeiro certificado tem de ser a folha
    invalid(validate_chain(
        &[inter.clone(), leaf.clone()].concat(),
        None,
    ));
    // raiz antes da intermediaria: o emissor da folha nao e o seguinte
    invalid(validate_chain(
        &[leaf.clone(), root.clone(), inter.clone()].concat(),
        None,
    ));
    // folha seguida de certificado que nao a emitiu
    let other = Hierarchy::new("other");
    invalid(validate_chain(
        &[leaf.clone(), other.inter_pem()].concat(),
        None,
    ));
    // intermediaria ausente com raiz esperada: a folha nao e assinada pela raiz
    invalid(validate_chain(&leaf, Some(&h.root_der())));
    // assinatura correta, mas o nome do emissor da folha nao e o assunto do certificado seguinte
    let aliased = h.issue_under_alias(&csr_pem(), "aliased");
    invalid(validate_chain(&[aliased, inter.clone()].concat(), None));
    // lixo, rotulo errado, vazio
    invalid(validate_chain(b"", None));
    invalid(validate_chain(
        b"-----BEGIN CERTIFICATE-----\nAAAA\n-----END CERTIFICATE-----\n",
        None,
    ));
    let relabeled = String::from_utf8(leaf.clone())
        .unwrap()
        .replace("CERTIFICATE", "X509 CERTIFICATE");
    invalid(validate_chain(relabeled.as_bytes(), None));
    // mais de 8 certificados
    let nine = [leaf.clone(), inter.repeat(8)].concat();
    invalid(validate_chain(&nine, None));
}

#[test]
fn the_leaf_must_be_a_client_certificate_and_not_a_ca() {
    let h = Hierarchy::new("leaf");
    for (kind, label) in [
        (LeafKind::Ca, "leaf that is a CA"),
        (LeafKind::NoEku, "leaf without extendedKeyUsage"),
        (LeafKind::ServerOnly, "leaf with serverAuth only"),
    ] {
        let leaf = h.issue(&csr_pem(), "bad", kind);
        let chain = h.chain(&leaf);
        assert!(
            matches!(
                validate_chain(&chain, None),
                Err(IdentityError::InvalidCertificate)
            ),
            "{label}"
        );
    }
}

#[test]
fn the_chain_must_end_at_the_expected_root() {
    let h = Hierarchy::new("mine");
    let foreign = Hierarchy::new("foreign");
    let leaf = h.issue(&csr_pem(), "leaf", LeafKind::Client);
    let chain = h.chain(&leaf);
    // raiz esperada de outra hierarquia
    invalid(validate_chain(&chain, Some(&foreign.root_der())));
    // a cadeia traz a SUA raiz (autoassinada, correta), mas a esperada e outra
    let with_root = [chain.clone(), h.root_pem()].concat();
    invalid(validate_chain(&with_root, Some(&foreign.root_der())));
    // raiz esperada ilegivel
    invalid(validate_chain(&chain, Some(b"not a certificate")));
    // a intermediaria alheia nunca se encadeia a minha raiz
    let theirs = foreign.chain(&foreign.issue(&csr_pem(), "foreign-leaf", LeafKind::Client));
    invalid(validate_chain(&theirs, Some(&h.root_der())));
}

#[test]
fn a_broken_signature_anywhere_in_the_chain_is_refused() {
    let h = Hierarchy::new("sig");
    let leaf = h.issue(&csr_pem(), "leaf", LeafKind::Client);
    let inter = h.inter_pem();
    invalid(validate_chain(
        &[tampered(&leaf), inter.clone()].concat(),
        None,
    ));
    // A assinatura da intermediaria so e verificavel contra o certificado SEGUINTE (a raiz):
    // sem ele (cadeia folha + intermediaria, como o SERVER envia) so a folha e conferida;
    // com a raiz na cadeia ou esperada, adulterar a intermediaria e detectado.
    let tampered_inter = [leaf.clone(), tampered(&inter)].concat();
    assert!(validate_chain(&tampered_inter, None).is_ok());
    invalid(validate_chain(&tampered_inter, Some(&h.root_der())));
    invalid(validate_chain(
        &[tampered_inter.clone(), h.root_pem()].concat(),
        None,
    ));
    invalid(validate_chain(
        &[leaf.clone(), inter.clone(), tampered(&h.root_pem())].concat(),
        None,
    ));
    // folha assinada por uma CA alheia com o mesmo nome de emissor nao serve
    let impostor = Hierarchy::new("sig"); // mesmo CN, outras chaves
    let forged = impostor.issue(&csr_pem(), "forged", LeafKind::Client);
    invalid(validate_chain(&[forged, inter].concat(), None));
}

#[test]
fn an_intermediate_must_be_a_ca_within_its_path_length() {
    let h = Hierarchy::new("path");
    // folha emitida por outra folha (nao-CA, mesmo nome e assinatura corretos) no meio da cadeia
    let middle = h.add_signer("middle", LeafKind::Client);
    let leaf = h.issue_with("middle", &csr_pem(), "child", LeafKind::Client);
    invalid(validate_chain(
        &[leaf.clone(), middle.clone(), h.inter_pem()].concat(),
        None,
    ));
    // sub-intermediaria sob uma intermediaria com pathlen:0
    let sub = h.add_sub_intermediate();
    let deep = h.issue_with("sub", &csr_pem(), "deep", LeafKind::Client);
    invalid(validate_chain(&[deep, sub, h.inter_pem()].concat(), None));
}

#[test]
fn an_invalid_or_foreign_certificate_never_replaces_the_pending_key() {
    let h = Hierarchy::new("store");
    let workspace = tempfile::tempdir().unwrap();
    let store = IdentityStore::open(
        &workspace.path().join("identity"),
        [7; 16],
        &MasterKeyProvider::from_master_key(Zeroizing::new([0x11; 32])),
    )
    .unwrap();
    let request = store.begin_enrollment("agent:store").unwrap();
    let leaf = h.issue(&request.pem, "mine", LeafKind::Client);
    // Assinatura quebrada, EKU ausente e certificado de OUTRA chave: nada e instalado
    // e a chave pendente continua la, intacta.
    let broken = [tampered(&leaf), h.inter_pem()].concat();
    let no_eku = h.chain(&h.issue(&request.pem, "noeku", LeafKind::NoEku));
    let foreign_key = h.chain(&h.issue(&csr_pem(), "foreign", LeafKind::Client));
    assert!(matches!(
        store.install_certificate(&broken),
        Err(IdentityError::InvalidCertificate)
    ));
    assert!(matches!(
        store.install_certificate(&no_eku),
        Err(IdentityError::InvalidCertificate)
    ));
    assert!(matches!(
        store.install_certificate(&foreign_key),
        Err(IdentityError::CertificateKeyMismatch)
    ));
    assert_eq!(store.state().unwrap(), IdentityState::PendingCertificate);
    // A chave pendente continua a mesma: o certificado correto ainda instala.
    store.install_certificate(&h.chain(&leaf)).unwrap();
    assert_eq!(store.state().unwrap(), IdentityState::Installed);
}
