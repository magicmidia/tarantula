//! 02-T9: nucleo da PKI do AGENT sem banco -- hierarquia, perfil dos certificados, verificadores
//! independentes (x509-parser e `openssl verify -x509_strict`), adulteracao, custodia das chaves e
//! a ferramenta `tarantula-server pki`. Exige `openssl` no PATH (falha, nao pula).

mod pki_support;

use std::{
    io::Write,
    path::Path,
    process::{Command, Stdio},
};

use pki_support::*;
use tarantula_server::pki::{
    CsrError, PkiError,
    authority::{
        DEFAULT_LEAF_VALIDITY_SECONDS, INTERMEDIATE_CERT_FILE, INTERMEDIATE_CSR_FILE,
        INTERMEDIATE_KEY_FILE, PkiAuthority, ROOT_CERT_FILE, ROOT_KEY_FILE,
    },
    cert as pki_cert, cli, parse_csr, pem_decode, pem_encode,
};
use x509_parser::{extensions::GeneralName, parse_x509_certificate};

const AGENT_ID: [u8; 16] = [
    0x01, 0x23, 0x45, 0x67, 0x89, 0xab, 0xcd, 0xef, 0x01, 0x23, 0x45, 0x67, 0x89, 0xab, 0xcd, 0xef,
];

fn issue(
    h: &Hierarchy,
    now: i64,
) -> (
    tarantula_server::pki::IssuedLeaf,
    ring::signature::EcdsaKeyPair,
) {
    let key = new_key();
    let csr = parse_csr(&csr_der(&key, "agent:ignored-label")).unwrap();
    (h.authority.issue_leaf(&csr, &AGENT_ID, now).unwrap(), key)
}

fn openssl(directory: &Path, args: &[&str]) -> std::process::Output {
    Command::new("openssl")
        .current_dir(directory)
        .args(args)
        .output()
        .expect("openssl precisa estar no PATH para os testes da PKI")
}

#[test]
fn the_leaf_has_exactly_the_profile_defined_by_the_server() {
    let now = now();
    let h = hierarchy(1095);
    let (leaf, key) = issue(&h, now);
    let (_, parsed) = parse_x509_certificate(&leaf.der).unwrap();

    assert_eq!(parsed.version().0, 2, "v3");
    assert_eq!(
        parsed.subject().to_string(),
        "CN=agent:01234567-89ab-cdef-0123-456789abcdef"
    );
    assert_eq!(
        parsed.issuer().as_raw(),
        parse_x509_certificate(h.authority.intermediate_der())
            .unwrap()
            .1
            .subject()
            .as_raw(),
        "issuer = bytes do subject da intermediaria"
    );
    let bc = parsed.basic_constraints().unwrap().unwrap();
    assert!(bc.critical && !bc.value.ca, "CA:FALSE critico");
    let ku = parsed.key_usage().unwrap().unwrap();
    assert!(
        ku.value.digital_signature() && !ku.value.key_cert_sign() && !ku.value.key_encipherment()
    );
    let eku = parsed.extended_key_usage().unwrap().unwrap();
    assert!(eku.value.client_auth && !eku.value.server_auth && !eku.value.any);
    let san = parsed.subject_alternative_name().unwrap().unwrap();
    assert_eq!(san.value.general_names.len(), 1);
    assert!(matches!(
        &san.value.general_names[0],
        GeneralName::URI(uri) if *uri == "urn:tarantula:agent:01234567-89ab-cdef-0123-456789abcdef"
    ));
    assert!(
        parsed
            .get_extension_unique(&x509_parser::oid_registry::OID_X509_EXT_SUBJECT_KEY_IDENTIFIER)
            .unwrap()
            .is_some()
    );
    assert!(
        parsed
            .get_extension_unique(&x509_parser::oid_registry::OID_X509_EXT_AUTHORITY_KEY_IDENTIFIER)
            .unwrap()
            .is_some()
    );
    assert_eq!(
        parsed.extensions().len(),
        6,
        "BC, KU, EKU, SAN, SKI, AKI e nada mais"
    );
    assert!(parsed.extensions().iter().filter(|e| e.critical).count() == 2);
    // serial: 128 bits aleatorios, nao zero, e o que o SERVER guardou
    assert_ne!(leaf.serial, [0; 16]);
    assert!(parsed.raw_serial().len() <= 17);
    // validade: ~1 min antes ate 180 dias; chave do AGENT, nao outra
    assert_eq!(leaf.not_before, now - 60);
    assert_eq!(leaf.not_after, now + DEFAULT_LEAF_VALIDITY_SECONDS);
    assert_eq!(parsed.validity().not_before.timestamp(), leaf.not_before);
    assert_eq!(parsed.validity().not_after.timestamp(), leaf.not_after);
    use ring::signature::KeyPair;
    assert_eq!(
        parsed.public_key().subject_public_key.data.as_ref(),
        key.public_key().as_ref()
    );
    // dois certificados nunca repetem o serial
    let (other, _) = issue(&h, now);
    assert_ne!(leaf.serial, other.serial);
}

#[test]
fn subject_san_and_eku_requested_in_the_csr_are_ignored() {
    let dir = tempfile::tempdir().unwrap();
    let out = openssl(
        dir.path(),
        &[
            "req",
            "-new",
            "-newkey",
            "ec",
            "-pkeyopt",
            "ec_paramgen_curve:prime256v1",
            "-nodes",
            "-keyout",
            "k.pem",
            "-subj",
            "/CN=admin/O=Evil",
            "-addext",
            "subjectAltName=DNS:evil.example,email:ceo@example.com",
            "-addext",
            "extendedKeyUsage=serverAuth,codeSigning",
            "-addext",
            "basicConstraints=CA:TRUE",
            "-outform",
            "DER",
            "-out",
            "c.der",
        ],
    );
    assert!(
        out.status.success(),
        "{}",
        String::from_utf8_lossy(&out.stderr)
    );
    let csr = parse_csr(&std::fs::read(dir.path().join("c.der")).unwrap()).unwrap();
    let h = hierarchy(1095);
    let leaf = h.authority.issue_leaf(&csr, &AGENT_ID, now()).unwrap();
    let (_, parsed) = parse_x509_certificate(&leaf.der).unwrap();
    assert_eq!(
        parsed.subject().to_string(),
        "CN=agent:01234567-89ab-cdef-0123-456789abcdef"
    );
    assert!(!parsed.is_ca());
    let eku = parsed.extended_key_usage().unwrap().unwrap().value;
    assert!(eku.client_auth && !eku.server_auth && !eku.code_signing);
    let san = parsed.subject_alternative_name().unwrap().unwrap();
    assert_eq!(san.value.general_names.len(), 1);
    assert!(!String::from_utf8_lossy(&leaf.der).contains("evil"));
}

#[test]
fn only_ecdsa_p256_requests_are_accepted_other_algorithms_are_unsupported() {
    let dir = tempfile::tempdir().unwrap();
    for (name, key_args, expected) in [
        (
            "p256",
            vec!["-newkey", "ec", "-pkeyopt", "ec_paramgen_curve:prime256v1"],
            None,
        ),
        (
            "p384",
            vec!["-newkey", "ec", "-pkeyopt", "ec_paramgen_curve:secp384r1"],
            Some(CsrError::Unsupported),
        ),
        (
            "rsa",
            vec!["-newkey", "rsa:2048"],
            Some(CsrError::Unsupported),
        ),
        (
            "ed25519",
            vec!["-newkey", "ed25519"],
            Some(CsrError::Unsupported),
        ),
    ] {
        let mut args = vec!["req", "-new", "-nodes", "-subj", "/CN=x", "-outform", "DER"];
        args.extend(key_args);
        let der = format!("{name}.der");
        let key = format!("{name}.key");
        args.extend(["-keyout", &key, "-out", &der]);
        let out = openssl(dir.path(), &args);
        assert!(
            out.status.success(),
            "{name}: {}",
            String::from_utf8_lossy(&out.stderr)
        );
        let result = parse_csr(&std::fs::read(dir.path().join(&der)).unwrap());
        match expected {
            None => assert!(result.is_ok(), "{name}"),
            Some(error) => assert_eq!(result.unwrap_err(), error, "{name}"),
        }
    }
}

#[test]
fn openssl_strict_verifies_the_chain_and_refuses_a_tampered_leaf() {
    let h = hierarchy(1095);
    let (leaf, _) = issue(&h, now());
    let dir = tempfile::tempdir().unwrap();
    let write = |name: &str, der: &[u8]| {
        std::fs::write(dir.path().join(name), pem_encode("CERTIFICATE", der)).unwrap()
    };
    write("leaf.pem", &leaf.der);
    write("inter.pem", h.authority.intermediate_der());
    write("root.pem", h.authority.root_der());
    let verify = |leaf: &str| {
        openssl(
            dir.path(),
            &[
                "verify",
                "-x509_strict",
                "-purpose",
                "sslclient",
                "-CAfile",
                "root.pem",
                "-untrusted",
                "inter.pem",
                leaf,
            ],
        )
    };
    let ok = verify("leaf.pem");
    assert!(
        ok.status.success(),
        "{}{}",
        String::from_utf8_lossy(&ok.stdout),
        String::from_utf8_lossy(&ok.stderr)
    );
    // sem a intermediaria a cadeia nao fecha
    let missing = openssl(
        dir.path(),
        &[
            "verify",
            "-x509_strict",
            "-purpose",
            "sslclient",
            "-CAfile",
            "root.pem",
            "leaf.pem",
        ],
    );
    assert!(!missing.status.success());
    // a folha nao serve como servidor (EKU)
    let as_server = openssl(
        dir.path(),
        &[
            "verify",
            "-x509_strict",
            "-purpose",
            "sslserver",
            "-CAfile",
            "root.pem",
            "-untrusted",
            "inter.pem",
            "leaf.pem",
        ],
    );
    assert!(!as_server.status.success());
    // um byte da assinatura trocado
    let mut forged = leaf.der.clone();
    *forged.last_mut().unwrap() ^= 0x01;
    write("forged.pem", &forged);
    assert!(!verify("forged.pem").status.success());
    // a raiz sozinha e uma ancora valida e a intermediaria passa no strict
    let inter = openssl(
        dir.path(),
        &["verify", "-x509_strict", "-CAfile", "root.pem", "inter.pem"],
    );
    assert!(
        inter.status.success(),
        "{}",
        String::from_utf8_lossy(&inter.stderr)
    );
}

#[test]
fn every_byte_of_the_leaf_matters_to_the_handshake_verifier() {
    let h = hierarchy(1095);
    let now = now();
    let (leaf, _) = issue(&h, now);
    h.authority.verify_leaf(&leaf.der, now).unwrap();
    for index in 0..leaf.der.len() {
        for bit in [0x01_u8, 0x80] {
            let mut forged = leaf.der.clone();
            forged[index] ^= bit;
            assert_eq!(
                h.authority.verify_leaf(&forged, now),
                Err(PkiError::Chain),
                "byte {index} bit {bit:#x} was accepted"
            );
        }
    }
    // fora da validade, de ambos os lados
    assert_eq!(
        h.authority.verify_leaf(&leaf.der, leaf.not_after + 1),
        Err(PkiError::Chain)
    );
    assert_eq!(
        h.authority.verify_leaf(&leaf.der, leaf.not_before - 1),
        Err(PkiError::Chain)
    );
}

#[test]
fn a_chain_from_another_hierarchy_does_not_verify() {
    let a = hierarchy(1095);
    let b = hierarchy(1095);
    let now = now();
    let (leaf_b, _) = issue(&b, now);
    assert!(b.authority.verify_leaf(&leaf_b.der, now).is_ok());
    // A ancora de A nao aceita a folha de B, com ou sem a intermediaria de B.
    let verifier =
        tarantula_server::pki::authority::client_verifier(a.authority.root_der()).unwrap();
    let with_b_intermediate = tarantula_server::pki::authority::verify_client_chain(
        verifier.as_ref(),
        &leaf_b.der,
        &[b.authority.intermediate_der()],
        now,
    );
    assert_eq!(with_b_intermediate, Err(PkiError::Chain));
    let without = tarantula_server::pki::authority::verify_client_chain(
        verifier.as_ref(),
        &leaf_b.der,
        &[],
        now,
    );
    assert_eq!(without, Err(PkiError::Chain));
    // A raiz sozinha como "folha" nao passa como cliente.
    assert!(
        tarantula_server::pki::authority::verify_client_chain(
            verifier.as_ref(),
            a.authority.root_der(),
            &[],
            now
        )
        .is_err()
    );
}

#[test]
fn the_leaf_never_outlives_the_intermediate_and_the_clock_must_be_inside_it() {
    let now = now();
    let h = hierarchy(30);
    let (_, inter) = parse_x509_certificate(h.authority.intermediate_der()).unwrap();
    let (leaf, _) = issue(&h, now);
    assert_eq!(leaf.not_after, inter.validity().not_after.timestamp());
    assert!(leaf.not_after < now + DEFAULT_LEAF_VALIDITY_SECONDS);
    let csr = parse_csr(&csr_der(&new_key(), "x")).unwrap();
    for outside in [
        now + 31 * 86_400,
        now - 3600 * 24 * 400,
        inter.validity().not_after.timestamp(),
    ] {
        assert_eq!(
            h.authority
                .issue_leaf(&csr, &AGENT_ID, outside)
                .map(|_| ())
                .unwrap_err(),
            PkiError::Clock,
            "{outside}"
        );
    }
    // no ultimo segundo valido ainda emite, e a folha e limitada
    let last = inter.validity().not_after.timestamp() - 1;
    let tail = h.authority.issue_leaf(&csr, &AGENT_ID, last).unwrap();
    assert_eq!(tail.not_after, last + 1);
}

#[test]
fn the_root_key_never_reaches_the_service_directory() {
    let h = hierarchy(1095);
    assert!(!h.server_dir.path().join(ROOT_KEY_FILE).exists());
    // a raiz offline tem a chave cifrada; sem a senha certa nada assina
    let signed = h.server_dir.path().join("second.pem");
    let wrong = cli::sign_intermediate(
        h.root_dir.path(),
        "correct horse battery stapl3",
        &h.server_dir.path().join(INTERMEDIATE_CSR_FILE),
        &signed,
        365,
        now(),
    );
    assert_eq!(wrong.unwrap_err(), PkiError::Sealed);
    // se alguem copiar a chave da raiz para o diretorio do servico, o carregamento falha fechado
    std::fs::copy(
        h.root_dir.path().join(ROOT_KEY_FILE),
        h.server_dir.path().join(ROOT_KEY_FILE),
    )
    .unwrap();
    assert_eq!(
        PkiAuthority::load(h.server_dir.path(), &PKI_KEY, DEFAULT_LEAF_VALIDITY_SECONDS).err(),
        Some(PkiError::RootKeyPresent)
    );
    let status = cli::status(h.server_dir.path(), now()).unwrap();
    assert!(
        status
            .lines
            .iter()
            .any(|line| line.contains("ALERTA") && line.contains(ROOT_KEY_FILE))
    );
}

#[test]
fn the_intermediate_key_is_sealed_bound_and_never_in_the_clear() {
    let a = hierarchy(1095);
    let b = hierarchy(1095);
    let sealed = std::fs::read(a.server_dir.path().join(INTERMEDIATE_KEY_FILE)).unwrap();
    assert_eq!(&sealed[..4], b"TPK1");
    assert!(
        !sealed.windows(11).any(|w| w
            == [
                0x30, 0x13, 0x06, 0x07, 0x2a, 0x86, 0x48, 0xce, 0x3d, 0x02, 0x01
            ]),
        "PKCS#8 em claro"
    );
    // chave mestra errada
    assert_eq!(
        PkiAuthority::load(
            a.server_dir.path(),
            &[0x5b; 32],
            DEFAULT_LEAF_VALIDITY_SECONDS
        )
        .err(),
        Some(PkiError::Sealed)
    );
    // arquivo selado de outra intermediaria (AAD = SPKI) nao abre
    std::fs::copy(
        b.server_dir.path().join(INTERMEDIATE_KEY_FILE),
        a.server_dir.path().join("swap.enc"),
    )
    .unwrap();
    std::fs::remove_file(a.server_dir.path().join(INTERMEDIATE_KEY_FILE)).unwrap();
    std::fs::rename(
        a.server_dir.path().join("swap.enc"),
        a.server_dir.path().join(INTERMEDIATE_KEY_FILE),
    )
    .unwrap();
    assert_eq!(
        PkiAuthority::load(a.server_dir.path(), &PKI_KEY, DEFAULT_LEAF_VALIDITY_SECONDS).err(),
        Some(PkiError::Sealed)
    );
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        let mode = std::fs::metadata(b.server_dir.path().join(INTERMEDIATE_KEY_FILE))
            .unwrap()
            .permissions()
            .mode();
        assert_eq!(mode & 0o777, 0o600);
    }
}

#[test]
fn import_refuses_anything_that_is_not_the_restricted_intermediate_of_the_pending_key() {
    let now = now();
    let root_dir = tempfile::tempdir().unwrap();
    let server = tempfile::tempdir().unwrap();
    cli::init_root(root_dir.path(), PASSWORD, now).unwrap();
    cli::init_intermediate(server.path(), &PKI_KEY).unwrap();
    let root_cert = root_dir.path().join(ROOT_CERT_FILE);
    let csr = server.path().join(INTERMEDIATE_CSR_FILE);
    let good = server.path().join("good.pem");
    cli::sign_intermediate(root_dir.path(), PASSWORD, &csr, &good, 1095, now).unwrap();

    // Certificado de outra chave (CSR de outra intermediaria): nao corresponde a chave pendente.
    let other_server = tempfile::tempdir().unwrap();
    cli::init_intermediate(other_server.path(), &PKI_KEY).unwrap();
    let foreign = other_server.path().join("foreign.pem");
    cli::sign_intermediate(
        root_dir.path(),
        PASSWORD,
        &other_server.path().join(INTERMEDIATE_CSR_FILE),
        &foreign,
        1095,
        now,
    )
    .unwrap();
    assert_eq!(
        cli::import_intermediate(server.path(), &PKI_KEY, &foreign, &root_cert, now).unwrap_err(),
        PkiError::Sealed
    );

    // Assinada por outra raiz.
    let other_root = tempfile::tempdir().unwrap();
    cli::init_root(other_root.path(), PASSWORD, now).unwrap();
    assert_eq!(
        cli::import_intermediate(
            server.path(),
            &PKI_KEY,
            &good,
            &other_root.path().join(ROOT_CERT_FILE),
            now
        )
        .unwrap_err(),
        PkiError::Profile
    );

    // Fora da validade.
    assert_eq!(
        cli::import_intermediate(
            server.path(),
            &PKI_KEY,
            &good,
            &root_cert,
            now + 1100 * 86_400
        )
        .unwrap_err(),
        PkiError::Clock
    );

    // Perfis errados, montados na mao com a chave pendente aberta: CA sem pathlen 0, sem EKU,
    // pathlen 1, EKU extra.
    let root_der =
        pem_decode("CERTIFICATE", &std::fs::read_to_string(&root_cert).unwrap()).unwrap();
    let root_pkcs8 = tarantula_server::pki::vault::open_root_key(
        PASSWORD,
        &std::fs::read(root_dir.path().join(ROOT_KEY_FILE)).unwrap(),
    )
    .unwrap();
    let root_key = pki_cert::signer_from_pkcs8(&root_pkcs8).unwrap();
    let good_der = pem_decode("CERTIFICATE", &std::fs::read_to_string(&good).unwrap()).unwrap();
    let good_parsed = pki_cert::parse(&good_der).unwrap();
    let root_parsed = pki_cert::parse(&root_der).unwrap();
    // Um certificado com perfil de RAIZ (sem pathlen 0, sem EKU) para a mesma chave pendente.
    let wrong = pki_cert::build(
        &pki_cert::Profile::Root,
        &pki_cert::Tbs {
            serial: &pki_cert::random_serial().unwrap(),
            issuer_name: root_parsed.subject_raw,
            subject_name: &pki_cert::name_cn(pki_cert::INTERMEDIATE_COMMON_NAME).unwrap(),
            not_before: now - 60,
            not_after: now + 1000 * 86_400,
            point: &good_parsed.point,
            authority_key_id: root_parsed.subject_key_id,
        },
        &root_key,
    )
    .unwrap();
    let wrong_path = server.path().join("wrong.pem");
    std::fs::write(&wrong_path, pem_encode("CERTIFICATE", &wrong)).unwrap();
    assert_eq!(
        cli::import_intermediate(server.path(), &PKI_KEY, &wrong_path, &root_cert, now)
            .unwrap_err(),
        PkiError::Profile
    );
    // Folha de AGENT apresentada como intermediaria.
    let leaf = pki_cert::build(
        &pki_cert::Profile::AgentLeaf {
            agent_id: &AGENT_ID,
        },
        &pki_cert::Tbs {
            serial: &pki_cert::random_serial().unwrap(),
            issuer_name: root_parsed.subject_raw,
            subject_name: &pki_cert::name_cn(pki_cert::INTERMEDIATE_COMMON_NAME).unwrap(),
            not_before: now - 60,
            not_after: now + 1000 * 86_400,
            point: &good_parsed.point,
            authority_key_id: root_parsed.subject_key_id,
        },
        &root_key,
    )
    .unwrap();
    let leaf_path = server.path().join("leaf.pem");
    std::fs::write(&leaf_path, pem_encode("CERTIFICATE", &leaf)).unwrap();
    assert_eq!(
        cli::import_intermediate(server.path(), &PKI_KEY, &leaf_path, &root_cert, now).unwrap_err(),
        PkiError::Profile
    );
    assert!(
        !server.path().join(INTERMEDIATE_CERT_FILE).exists(),
        "nada foi instalado"
    );

    // O bom entra; uma segunda importacao nao sobrescreve.
    cli::import_intermediate(server.path(), &PKI_KEY, &good, &root_cert, now).unwrap();
    assert_eq!(
        cli::import_intermediate(server.path(), &PKI_KEY, &good, &root_cert, now).unwrap_err(),
        PkiError::File
    );
}

#[test]
fn status_reports_validity_and_warns_before_rotation_is_late() {
    let now = now();
    let h = hierarchy(1095);
    let text = cli::status(h.server_dir.path(), now)
        .unwrap()
        .lines
        .join("\n");
    assert!(
        text.contains("intermediate.days_remaining 1094")
            || text.contains("intermediate.days_remaining 1095")
    );
    assert!(!text.contains("ALERTA"));
    // 200 dias restantes: abaixo de 180 + margem de 60 -> alerta; fora da validade -> alerta.
    let short = hierarchy(200);
    let warned = cli::status(short.server_dir.path(), now)
        .unwrap()
        .lines
        .join("\n");
    assert!(warned.contains("ALERTA: inicie a rotacao"), "{warned}");
    let expired = cli::status(short.server_dir.path(), now + 400 * 86_400)
        .unwrap()
        .lines
        .join("\n");
    assert!(expired.contains("fora da validade"));
}

// ---- binario -----------------------------------------------------------------------------------

fn server_binary() -> Command {
    Command::new(env!("CARGO_BIN_EXE_tarantula-server"))
}

fn run_with_stdin(mut command: Command, stdin: &str) -> std::process::Output {
    let mut child = command
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .spawn()
        .unwrap();
    child
        .stdin
        .take()
        .unwrap()
        .write_all(stdin.as_bytes())
        .unwrap();
    child.wait_with_output().unwrap()
}

#[test]
fn the_pki_command_runs_the_offline_ceremony_without_printing_any_secret() {
    let root_dir = tempfile::tempdir().unwrap();
    let server_dir = tempfile::tempdir().unwrap();
    let key_hex = "5a".repeat(32);
    let mut outputs = String::new();
    let mut run = |args: &[&str], stdin: &str| {
        let mut command = server_binary();
        command.args(args).env("TARANTULA_PKI_KEY", &key_hex);
        let out = run_with_stdin(command, stdin);
        outputs.push_str(&String::from_utf8_lossy(&out.stdout));
        outputs.push_str(&String::from_utf8_lossy(&out.stderr));
        out
    };
    let root = root_dir.path().join("r");
    let root = root.to_str().unwrap();
    let server = server_dir.path().to_str().unwrap();
    let csr = server_dir.path().join(INTERMEDIATE_CSR_FILE);
    let signed = server_dir.path().join("signed.pem");

    // confirmacao diferente: falha e nada e criado
    assert!(
        !run(
            &["pki", "init-root", "--dir", root],
            &format!("{PASSWORD}\n{PASSWORD}x\n")
        )
        .status
        .success()
    );
    assert!(!Path::new(root).join(ROOT_KEY_FILE).exists());
    // senha curta: recusada
    assert!(
        !run(&["pki", "init-root", "--dir", root], "short\nshort\n")
            .status
            .success()
    );
    assert!(
        run(
            &["pki", "init-root", "--dir", root],
            &format!("{PASSWORD}\n{PASSWORD}\n")
        )
        .status
        .success()
    );
    assert!(
        run(&["pki", "init-intermediate", "--dir", server], "")
            .status
            .success()
    );
    assert!(
        !run(
            &[
                "pki",
                "sign-intermediate",
                "--root-dir",
                root,
                "--csr",
                csr.to_str().unwrap(),
                "--out",
                signed.to_str().unwrap()
            ],
            "wrong password here\n"
        )
        .status
        .success()
    );
    assert!(
        run(
            &[
                "pki",
                "sign-intermediate",
                "--root-dir",
                root,
                "--csr",
                csr.to_str().unwrap(),
                "--out",
                signed.to_str().unwrap()
            ],
            &format!("{PASSWORD}\n")
        )
        .status
        .success()
    );
    let root_cert = format!("{root}/{ROOT_CERT_FILE}");
    assert!(
        run(
            &[
                "pki",
                "import-intermediate",
                "--dir",
                server,
                "--cert",
                signed.to_str().unwrap(),
                "--root-cert",
                &root_cert
            ],
            ""
        )
        .status
        .success()
    );
    let status = run(&["pki", "status", "--dir", server], "");
    assert!(status.status.success());
    assert!(String::from_utf8_lossy(&status.stdout).contains("intermediate.sha256"));

    // nao existe `sign` e nenhum comando imprime chave ou senha
    assert!(!run(&["pki", "sign", "--dir", server], "").status.success());
    assert!(!outputs.contains("PRIVATE"));
    assert!(!outputs.contains(PASSWORD));
    assert!(!outputs.contains(&key_hex));
    // o diretorio do servico nao recebeu a chave da raiz e a autoridade carrega
    assert!(!server_dir.path().join(ROOT_KEY_FILE).exists());
    PkiAuthority::load(server_dir.path(), &PKI_KEY, DEFAULT_LEAF_VALIDITY_SECONDS).unwrap();
}

// ---- Revisao do Senior M2: pathlen 0 e EKU da intermediaria ------------------------------------

use ring::signature::EcdsaKeyPair;
use tarantula_server::pki::{authority, vault};

fn ca_cert(
    profile: &pki_cert::Profile<'_>,
    issuer: (&[u8], &EcdsaKeyPair, Option<[u8; 20]>),
    subject_cn: &str,
    subject_key: &EcdsaKeyPair,
    now: i64,
) -> Vec<u8> {
    let point = pki_cert::public_point(subject_key).unwrap();
    pki_cert::build(
        profile,
        &pki_cert::Tbs {
            serial: &pki_cert::random_serial().unwrap(),
            issuer_name: issuer.0,
            subject_name: &pki_cert::name_cn(subject_cn).unwrap(),
            not_before: now - 60,
            not_after: now + 1000 * 86_400,
            point: &point,
            authority_key_id: issuer.2,
        },
        issuer.1,
    )
    .unwrap()
}

fn random_name() -> String {
    let mut bytes = [0_u8; 6];
    ring::rand::SecureRandom::fill(&ring::rand::SystemRandom::new(), &mut bytes).unwrap();
    tarantula_server::pki::hex(&bytes)
}

#[test]
fn import_refuses_pathlen_other_than_zero_and_extra_eku_even_signed_by_the_right_root() {
    let now = now();
    let root_dir = tempfile::tempdir().unwrap();
    let server = tempfile::tempdir().unwrap();
    cli::init_root(root_dir.path(), PASSWORD, now).unwrap();
    cli::init_intermediate(server.path(), &PKI_KEY).unwrap();
    let root_cert = root_dir.path().join(ROOT_CERT_FILE);
    let root_der =
        pem_decode("CERTIFICATE", &std::fs::read_to_string(&root_cert).unwrap()).unwrap();
    let root = pki_cert::parse(&root_der).unwrap();
    let root_pkcs8 = vault::open_root_key(
        PASSWORD,
        &std::fs::read(root_dir.path().join(ROOT_KEY_FILE)).unwrap(),
    )
    .unwrap();
    let root_key = pki_cert::signer_from_pkcs8(&root_pkcs8).unwrap();
    let csr_text = std::fs::read_to_string(server.path().join(INTERMEDIATE_CSR_FILE)).unwrap();
    let pending = parse_csr(&pem_decode("CERTIFICATE REQUEST", &csr_text).unwrap()).unwrap();
    let sign = |profile: pki_cert::Profile<'_>| {
        let der = pki_cert::build(
            &profile,
            &pki_cert::Tbs {
                serial: &pki_cert::random_serial().unwrap(),
                issuer_name: root.subject_raw,
                subject_name: &pki_cert::name_cn(pki_cert::INTERMEDIATE_COMMON_NAME).unwrap(),
                not_before: now - 60,
                not_after: now + 1000 * 86_400,
                point: &pending.point,
                authority_key_id: root.subject_key_id,
            },
            &root_key,
        )
        .unwrap();
        let path = server
            .path()
            .join(format!("candidate-{}.pem", random_name()));
        std::fs::write(&path, pem_encode("CERTIFICATE", &der)).unwrap();
        path
    };
    let import =
        |path: &Path| cli::import_intermediate(server.path(), &PKI_KEY, path, &root_cert, now);

    for (name, profile) in [
        (
            "pathlen 1",
            pki_cert::Profile::IntermediateOffProfile {
                path_len: Some(1),
                extra_server_auth: false,
            },
        ),
        (
            "sem pathlen",
            pki_cert::Profile::IntermediateOffProfile {
                path_len: None,
                extra_server_auth: false,
            },
        ),
        (
            "EKU extra (serverAuth)",
            pki_cert::Profile::IntermediateOffProfile {
                path_len: Some(0),
                extra_server_auth: true,
            },
        ),
    ] {
        assert_eq!(
            import(&sign(profile)).unwrap_err(),
            PkiError::Profile,
            "{name}"
        );
        assert!(
            !server.path().join(INTERMEDIATE_CERT_FILE).exists(),
            "{name}: nada instalado"
        );
    }
    // Controle: o mesmo caminho com o perfil correto importa.
    import(&sign(pki_cert::Profile::IntermediateOffProfile {
        path_len: Some(0),
        extra_server_auth: false,
    }))
    .unwrap();
}

/// sub-CA assinada por `parent` + folha de AGENT assinada pela sub-CA.
fn sub_ca_and_leaf(parent: (&[u8], &EcdsaKeyPair, [u8; 20]), now: i64) -> (Vec<u8>, Vec<u8>) {
    let sub_key = new_key();
    let sub_der = ca_cert(
        &pki_cert::Profile::IntermediateOffProfile {
            path_len: Some(0),
            extra_server_auth: false,
        },
        (parent.0, parent.1, Some(parent.2)),
        "Sub CA",
        &sub_key,
        now,
    );
    let sub = pki_cert::parse(&sub_der).unwrap();
    let leaf = ca_cert(
        &pki_cert::Profile::AgentLeaf {
            agent_id: &AGENT_ID,
        },
        (
            sub.subject_raw,
            &sub_key,
            Some(pki_cert::key_id(&sub.point)),
        ),
        "ignored",
        &new_key(),
        now,
    );
    (sub_der, leaf)
}

#[test]
fn a_sub_ca_below_the_pathlen_zero_intermediate_cannot_issue_client_certificates() {
    let now = now();
    // Real: raiz offline -> intermediaria (pathlen 0) -> sub-CA -> folha.
    let h = hierarchy(1095);
    let inter = pki_cert::parse(h.authority.intermediate_der()).unwrap();
    let sealed = vault::read_sealed(&h.server_dir.path().join(INTERMEDIATE_KEY_FILE)).unwrap();
    let spki = tarantula_server::pki::csr::spki_from_point(&inter.point);
    let pkcs8 =
        vault::open_intermediate_key(&PKI_KEY, &sealed, &tarantula_server::pki::sha256(&spki))
            .unwrap();
    let inter_key = pki_cert::signer_from_pkcs8(&pkcs8).unwrap();
    let (sub, leaf) = sub_ca_and_leaf(
        (
            inter.subject_raw,
            &inter_key,
            pki_cert::key_id(&inter.point),
        ),
        now,
    );
    let verifier = authority::client_verifier(h.authority.root_der()).unwrap();
    assert_eq!(
        authority::verify_client_chain(
            verifier.as_ref(),
            &leaf,
            &[&sub, h.authority.intermediate_der()],
            now
        ),
        Err(PkiError::Chain),
        "o webpki recusa a cadeia por causa de pathlen:0"
    );

    // Controle: a MESMA construcao sob uma intermediaria sem pathlen e aceita, entao a recusa acima
    // vem do pathlen e nao de um defeito da sub-CA ou da folha.
    let root_key = new_key();
    let root_name = pki_cert::name_cn("Control Root").unwrap();
    let root_der = ca_cert(
        &pki_cert::Profile::Root,
        (&root_name, &root_key, None),
        "Control Root",
        &root_key,
        now,
    );
    let root = pki_cert::parse(&root_der).unwrap();
    let open_key = new_key();
    let open_der = ca_cert(
        &pki_cert::Profile::IntermediateOffProfile {
            path_len: None,
            extra_server_auth: false,
        },
        (root.subject_raw, &root_key, root.subject_key_id),
        "Control Open CA",
        &open_key,
        now,
    );
    let open = pki_cert::parse(&open_der).unwrap();
    let (control_sub, control_leaf) = sub_ca_and_leaf(
        (open.subject_raw, &open_key, pki_cert::key_id(&open.point)),
        now,
    );
    let control = authority::client_verifier(&root_der).unwrap();
    assert_eq!(
        authority::verify_client_chain(
            control.as_ref(),
            &control_leaf,
            &[&control_sub, &open_der],
            now
        ),
        Ok(())
    );
}

// ---- Revisao do Senior B7: validade da intermediaria na inicializacao do serve -------------------

#[test]
fn startup_check_fails_closed_when_the_intermediate_is_expired_and_warns_near_the_end() {
    use tarantula_server::pki::authority::{RotationState, rotation_state};
    let now = now();
    let leaf = DEFAULT_LEAF_VALIDITY_SECONDS;

    let healthy = hierarchy(1095);
    assert_eq!(healthy.authority.startup_check(now), Ok(None));

    // 200 dias restantes: abaixo de 180 + 60 -> o servico sobe, mas com aviso claro.
    let short = hierarchy(200);
    let warning = short.authority.startup_check(now).unwrap().expect("aviso");
    assert!(
        warning.contains("ALERTA") && warning.contains("vence em"),
        "{warning}"
    );

    // Vencida (ou ainda nao valida): erro, o servico nao sobe.
    assert_eq!(
        short.authority.startup_check(now + 400 * 86_400),
        Err(PkiError::Clock)
    );
    assert_eq!(
        short.authority.startup_check(now - 400 * 86_400),
        Err(PkiError::Clock)
    );

    // A funcao pura e a mesma do `status`.
    assert_eq!(
        rotation_state(0, 1000 * 86_400, 10, leaf),
        RotationState::Ok
    );
    assert_eq!(
        rotation_state(0, 100 * 86_400, 10, leaf),
        RotationState::RotateSoon { days_left: 99 }
    );
    assert_eq!(rotation_state(0, 100, 100, leaf), RotationState::Expired);
    assert_eq!(
        rotation_state(50, 100, 10, leaf),
        RotationState::NotYetValid
    );
    // exatamente no limite 180+60 dias: ainda nao avisa; um segundo antes, avisa.
    let limit = leaf + 60 * 86_400;
    assert_eq!(rotation_state(0, limit, 0, leaf), RotationState::Ok);
    assert!(matches!(
        rotation_state(0, limit - 1, 0, leaf),
        RotationState::RotateSoon { .. }
    ));
}
