//! `tarantula-server pki ...` (PKI-AGENT.md §7).
//!
//! `init-root` e `sign-intermediate` rodam na maquina OFFLINE da raiz (senha por stdin, argon2id);
//! `init-intermediate`, `import-intermediate`, `status` e `revoke` rodam no SERVER. Nao existe
//! `sign`: a emissao de folhas so acontece no fluxo de grant (`/agent/v1/enroll`). Nenhum comando
//! imprime chave privada, senha ou conteudo selado.

use std::{
    env,
    error::Error,
    io::{BufRead, IsTerminal},
    path::Path,
};

use ring::{
    rand::SystemRandom,
    signature::{ECDSA_P256_SHA256_ASN1_SIGNING, EcdsaKeyPair},
};
use zeroize::Zeroizing;

use super::{
    PkiError,
    authority::{
        DEFAULT_LEAF_VALIDITY_SECONDS, INTERMEDIATE_CERT_FILE, INTERMEDIATE_CSR_FILE,
        INTERMEDIATE_KEY_FILE, ROOT_CERT_FILE, ROOT_KEY_FILE, RotationState, read_certificate,
        rotation_state, validate_intermediate, validate_root,
    },
    cert::{self, Profile, Tbs},
    csr::{self, parse_csr, spki_from_point},
    decode_hex_exact, hex, pem_decode, pem_encode, sha256, vault,
};

const ROOT_VALIDITY_DAYS: i64 = 3650;
pub const DEFAULT_INTERMEDIATE_DAYS: i64 = 1095;
const NOT_BEFORE_SKEW_SECONDS: i64 = 60;

pub fn unix_now() -> i64 {
    std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .map_or(0, |elapsed| elapsed.as_secs() as i64)
}

fn private_dir(dir: &Path) -> Result<(), PkiError> {
    let mut builder = std::fs::DirBuilder::new();
    builder.recursive(true);
    #[cfg(unix)]
    std::os::unix::fs::DirBuilderExt::mode(&mut builder, 0o700);
    builder.create(dir).map_err(|_| PkiError::File)
}

fn new_signing_key() -> Result<(Zeroizing<Vec<u8>>, EcdsaKeyPair), PkiError> {
    let pkcs8 = EcdsaKeyPair::generate_pkcs8(&ECDSA_P256_SHA256_ASN1_SIGNING, &SystemRandom::new())
        .map_err(|_| PkiError::Crypto)?;
    let pkcs8 = Zeroizing::new(pkcs8.as_ref().to_vec());
    let key = cert::signer_from_pkcs8(&pkcs8)?;
    Ok((pkcs8, key))
}

/// Gera a raiz: `root.key.enc` (senha) e `root.cert.pem` em `dir`. Recusa se ja existirem.
pub fn init_root(dir: &Path, password: &str, now: i64) -> Result<[u8; 32], PkiError> {
    crate::password_policy::validate_password(password).map_err(|_| PkiError::Sealed)?;
    private_dir(dir)?;
    let (pkcs8, key) = new_signing_key()?;
    let point = cert::public_point(&key)?;
    let name = cert::name_cn(cert::ROOT_COMMON_NAME)?;
    let serial = cert::random_serial()?;
    let der = cert::build(
        &Profile::Root,
        &Tbs {
            serial: &serial,
            issuer_name: &name,
            subject_name: &name,
            not_before: now - NOT_BEFORE_SKEW_SECONDS,
            not_after: now + ROOT_VALIDITY_DAYS * 86_400,
            point: &point,
            authority_key_id: None,
        },
        &key,
    )?;
    let sealed = vault::seal_root_key(password, &pkcs8)?;
    // A chave primeiro: um certificado sem chave seria um estado sem uso, a chave sem certificado
    // e recuperavel.
    vault::write_new_private(&dir.join(ROOT_KEY_FILE), &sealed)?;
    vault::write_new_public(
        &dir.join(ROOT_CERT_FILE),
        pem_encode("CERTIFICATE", &der).as_bytes(),
    )?;
    Ok(sha256(&der))
}

/// Gera a chave da intermediaria (selada sob `TARANTULA_PKI_KEY`) e o CSR em `dir`.
pub fn init_intermediate(dir: &Path, pki_key: &[u8; 32]) -> Result<(), PkiError> {
    private_dir(dir)?;
    let (pkcs8, key) = new_signing_key()?;
    let point = cert::public_point(&key)?;
    let spki_hash = sha256(&spki_from_point(&point));
    let name = cert::name_cn(cert::INTERMEDIATE_COMMON_NAME)?;
    let request = csr::build_csr(&key, &name)?;
    let sealed = vault::seal_intermediate_key(pki_key, &pkcs8, &spki_hash)?;
    vault::write_new_private(&dir.join(INTERMEDIATE_KEY_FILE), &sealed)?;
    vault::write_new_public(
        &dir.join(INTERMEDIATE_CSR_FILE),
        pem_encode("CERTIFICATE REQUEST", &request).as_bytes(),
    )
}

/// Na maquina da raiz: assina o CSR da intermediaria (assunto e perfil definidos aqui).
pub fn sign_intermediate(
    root_dir: &Path,
    password: &str,
    csr_path: &Path,
    out_path: &Path,
    days: i64,
    now: i64,
) -> Result<[u8; 32], PkiError> {
    if !(30..=3650).contains(&days) {
        return Err(PkiError::Profile);
    }
    let csr_text = String::from_utf8(vault::read_public(csr_path)?).map_err(|_| PkiError::File)?;
    let request = pem_decode("CERTIFICATE REQUEST", &csr_text).ok_or(PkiError::File)?;
    let request = parse_csr(&request).map_err(|_| PkiError::Key)?;
    let root_der = read_certificate(&root_dir.join(ROOT_CERT_FILE))?;
    let root = cert::parse(&root_der)?;
    validate_root(&root)?;
    let pkcs8 = vault::open_root_key(
        password,
        &vault::read_sealed(&root_dir.join(ROOT_KEY_FILE))?,
    )?;
    let root_key = cert::signer_from_pkcs8(&pkcs8)?;
    if cert::public_point(&root_key)? != root.point {
        return Err(PkiError::Key);
    }
    if now < root.not_before || now >= root.not_after {
        return Err(PkiError::Clock);
    }
    let serial = cert::random_serial()?;
    let subject = cert::name_cn(cert::INTERMEDIATE_COMMON_NAME)?;
    let der = cert::build(
        &Profile::Intermediate,
        &Tbs {
            serial: &serial,
            issuer_name: root.subject_raw,
            subject_name: &subject,
            not_before: (now - NOT_BEFORE_SKEW_SECONDS).max(root.not_before),
            not_after: (now + days * 86_400).min(root.not_after),
            point: &request.point,
            authority_key_id: root.subject_key_id,
        },
        &root_key,
    )?;
    validate_intermediate(&cert::parse(&der)?, &root)?;
    vault::write_new_public(out_path, pem_encode("CERTIFICATE", &der).as_bytes())?;
    Ok(sha256(&der))
}

/// No SERVER: valida o certificado assinado pela raiz contra a chave pendente e o instala.
pub fn import_intermediate(
    dir: &Path,
    pki_key: &[u8; 32],
    cert_path: &Path,
    root_cert_path: &Path,
    now: i64,
) -> Result<[u8; 32], PkiError> {
    let root_der = read_certificate(root_cert_path)?;
    let root = cert::parse(&root_der)?;
    validate_root(&root)?;
    let intermediate_der = read_certificate(cert_path)?;
    let intermediate = cert::parse(&intermediate_der)?;
    validate_intermediate(&intermediate, &root)?;
    if now < intermediate.not_before || now >= intermediate.not_after {
        return Err(PkiError::Clock);
    }
    let spki_hash = sha256(&spki_from_point(&intermediate.point));
    let pkcs8 = vault::open_intermediate_key(
        pki_key,
        &vault::read_sealed(&dir.join(INTERMEDIATE_KEY_FILE))?,
        &spki_hash,
    )?;
    if cert::public_point(&cert::signer_from_pkcs8(&pkcs8)?)? != intermediate.point {
        return Err(PkiError::Key);
    }
    // A ancora publica fica ao lado; se ja existir, precisa ser a mesma.
    let anchor = dir.join(ROOT_CERT_FILE);
    match std::fs::symlink_metadata(&anchor) {
        Ok(_) if read_certificate(&anchor)? != root_der => return Err(PkiError::Profile),
        Ok(_) => {}
        Err(_) => {
            vault::write_new_public(&anchor, pem_encode("CERTIFICATE", &root_der).as_bytes())?
        }
    }
    vault::write_new_public(
        &dir.join(INTERMEDIATE_CERT_FILE),
        pem_encode("CERTIFICATE", &intermediate_der).as_bytes(),
    )?;
    Ok(sha256(&intermediate_der))
}

/// Abre `intermediate.key.enc` com `key` e confere que e a chave do certificado da intermediaria.
fn open_intermediate(
    dir: &Path,
    key: &[u8; 32],
) -> Result<(Zeroizing<Vec<u8>>, [u8; 32]), PkiError> {
    let der = read_certificate(&dir.join(INTERMEDIATE_CERT_FILE))?;
    let intermediate = cert::parse(&der)?;
    let spki_hash = sha256(&spki_from_point(&intermediate.point));
    let pkcs8 = vault::open_intermediate_key(
        key,
        &vault::read_sealed(&dir.join(INTERMEDIATE_KEY_FILE))?,
        &spki_hash,
    )?;
    if cert::public_point(&cert::signer_from_pkcs8(&pkcs8)?)? != intermediate.point {
        return Err(PkiError::Key);
    }
    Ok((pkcs8, spki_hash))
}

/// `keys rotate --key pki --dry-run`: o arquivo abre com a chave atual? Nada e gravado.
pub fn check_intermediate_key(dir: &Path, key: &[u8; 32]) -> Result<(), PkiError> {
    open_intermediate(dir, key).map(|_| ())
}

/// `keys rotate --key pki` (B6): re-sela `intermediate.key.enc` da chave `old` para a `new`. O arquivo novo nasce ao lado
/// (`.new`), e conferido abrindo-o com a chave nova, e so entao substitui o antigo (renomeacao atomica): uma falha no meio
/// deixa o arquivo antigo intacto, nunca um arquivo misto.
pub fn rotate_intermediate_key(dir: &Path, old: &[u8; 32], new: &[u8; 32]) -> Result<(), PkiError> {
    let (pkcs8, spki_hash) = open_intermediate(dir, old)?;
    let staged = dir.join(format!("{INTERMEDIATE_KEY_FILE}.new"));
    // Sobra de uma tentativa que caiu no meio: e nossa, e nunca e a copia valida.
    let _ = std::fs::remove_file(&staged);
    vault::write_new_private(
        &staged,
        &vault::seal_intermediate_key(new, &pkcs8, &spki_hash)?,
    )?;
    let verified = vault::open_intermediate_key(new, &vault::read_sealed(&staged)?, &spki_hash)
        .and_then(|again| {
            if *again == *pkcs8 {
                Ok(())
            } else {
                Err(PkiError::Key)
            }
        });
    if let Err(error) = verified {
        let _ = std::fs::remove_file(&staged);
        return Err(error);
    }
    std::fs::rename(&staged, dir.join(INTERMEDIATE_KEY_FILE)).map_err(|_| PkiError::File)?;
    // Unix: a renomeacao so e durável depois do fsync do diretório (no Windows o diretório não se abre assim).
    #[cfg(unix)]
    if let Ok(handle) = std::fs::File::open(dir) {
        let _ = handle.sync_all();
    }
    Ok(())
}

pub struct Status {
    pub lines: Vec<String>,
}

/// Validades, serial, fingerprints e alertas. Sem segredo.
pub fn status(dir: &Path, now: i64) -> Result<Status, PkiError> {
    let mut lines = Vec::new();
    let root_der = read_certificate(&dir.join(ROOT_CERT_FILE))?;
    let root = cert::parse(&root_der)?;
    validate_root(&root)?;
    lines.push(format!("root.sha256 {}", hex(&sha256(&root_der))));
    lines.push(format!("root.not_after_unix {}", root.not_after));
    let intermediate_der = read_certificate(&dir.join(INTERMEDIATE_CERT_FILE))?;
    let intermediate = cert::parse(&intermediate_der)?;
    validate_intermediate(&intermediate, &root)?;
    lines.push(format!(
        "intermediate.sha256 {}",
        hex(&sha256(&intermediate_der))
    ));
    lines.push(format!("intermediate.serial {}", hex(intermediate.serial)));
    lines.push(format!(
        "intermediate.not_before_unix {}",
        intermediate.not_before
    ));
    lines.push(format!(
        "intermediate.not_after_unix {}",
        intermediate.not_after
    ));
    let remaining = intermediate.not_after - now;
    lines.push(format!(
        "intermediate.days_remaining {}",
        remaining.div_euclid(86_400)
    ));
    let state = rotation_state(
        intermediate.not_before,
        intermediate.not_after,
        now,
        DEFAULT_LEAF_VALIDITY_SECONDS,
    );
    if matches!(state, RotationState::Expired | RotationState::NotYetValid) {
        lines.push(
            "ALERTA: a intermediaria esta fora da validade; nenhuma folha sera emitida.".into(),
        );
    } else if matches!(state, RotationState::RotateSoon { .. }) {
        lines.push(
            "ALERTA: inicie a rotacao da intermediaria (restam menos de 180 dias mais a margem)."
                .into(),
        );
    }
    if std::fs::symlink_metadata(dir.join(ROOT_KEY_FILE)).is_ok() {
        lines.push(format!(
            "ALERTA: {ROOT_KEY_FILE} esta neste diretorio; a chave da raiz deve ficar so na maquina offline (o serve recusa subir)."
        ));
    }
    Ok(Status { lines })
}

// ---- linha de comando --------------------------------------------------------------------------

fn option<'a>(args: &'a [String], name: &str) -> Option<&'a str> {
    args.iter()
        .position(|arg| arg == name)
        .and_then(|index| args.get(index + 1))
        .map(String::as_str)
}

fn required<'a>(args: &'a [String], name: &str) -> Result<&'a str, Box<dyn Error>> {
    option(args, name).ok_or_else(|| format!("falta {name}").into())
}

fn read_password_line(prompt: &str) -> Result<Zeroizing<String>, Box<dyn Error>> {
    let stdin = std::io::stdin();
    if stdin.is_terminal() {
        eprintln!("{prompt}");
        return Ok(Zeroizing::new(rpassword::read_password()?));
    }
    let mut line = Zeroizing::new(String::new());
    stdin.lock().read_line(&mut line)?;
    while line.ends_with(['\n', '\r']) {
        line.pop();
    }
    Ok(line)
}

fn pki_key() -> Result<[u8; 32], Box<dyn Error>> {
    crate::bootstrap::load_pki_key()
}

pub async fn run(args: &[String]) -> Result<(), Box<dyn Error>> {
    let command = args.first().map(String::as_str);
    let rest = args.get(1..).unwrap_or(&[]);
    let now = unix_now();
    match command {
        Some("init-root") => {
            let dir = required(rest, "--dir")?;
            let password = read_password_line("Senha da chave da raiz:")?;
            let confirmation = read_password_line("Repita a senha:")?;
            if *password != *confirmation {
                return Err("as senhas nao conferem".into());
            }
            let fingerprint = init_root(Path::new(dir), &password, now)?;
            println!("Raiz criada. root.sha256 {}", hex(&fingerprint));
            println!(
                "Copie SOMENTE {ROOT_CERT_FILE} para o SERVER; {ROOT_KEY_FILE} nunca sai desta maquina."
            );
        }
        Some("sign-intermediate") => {
            let days = option(rest, "--days")
                .map(str::parse::<i64>)
                .transpose()?
                .unwrap_or(DEFAULT_INTERMEDIATE_DAYS);
            let password = read_password_line("Senha da chave da raiz:")?;
            let fingerprint = sign_intermediate(
                Path::new(required(rest, "--root-dir")?),
                &password,
                Path::new(required(rest, "--csr")?),
                Path::new(required(rest, "--out")?),
                days,
                now,
            )?;
            println!(
                "Intermediaria assinada. intermediate.sha256 {}",
                hex(&fingerprint)
            );
        }
        Some("init-intermediate") => {
            init_intermediate(Path::new(required(rest, "--dir")?), &pki_key()?)?;
            println!(
                "Chave da intermediaria criada (selada). Envie {INTERMEDIATE_CSR_FILE} a maquina da raiz."
            );
        }
        Some("import-intermediate") => {
            let fingerprint = import_intermediate(
                Path::new(required(rest, "--dir")?),
                &pki_key()?,
                Path::new(required(rest, "--cert")?),
                Path::new(required(rest, "--root-cert")?),
                now,
            )?;
            println!(
                "Intermediaria importada. intermediate.sha256 {}",
                hex(&fingerprint)
            );
        }
        Some("status") => {
            for line in status(Path::new(required(rest, "--dir")?), now)?.lines {
                println!("{line}");
            }
            if rest.iter().any(|arg| arg == "--export-revoked") {
                let database = recovery_database().await?;
                let rows: Vec<(Vec<u8>, i64)> = sqlx::query_as(
                    "SELECT cert_sha256, revoked_at_unix FROM tarantula.list_revoked_agent_certificates()",
                )
                .fetch_all(&database)
                .await?;
                for (fingerprint, revoked_at) in rows {
                    println!("revoked {} {revoked_at}", hex(&fingerprint));
                }
            }
        }
        Some("revoke") => {
            let fingerprint: [u8; 32] = decode_hex_exact(
                rest.first()
                    .map(String::as_str)
                    .ok_or("falta o fingerprint (64 hex minusculos)")?,
            )
            .ok_or("fingerprint invalido: 64 hexadecimais minusculos")?;
            let database = recovery_database().await?;
            let revoked: bool =
                sqlx::query_scalar("SELECT tarantula.revoke_agent_certificate_console($1)")
                    .bind(fingerprint.as_slice())
                    .fetch_one(&database)
                    .await?;
            println!(
                "{}",
                if revoked {
                    "Certificado revogado; as sessoes abertas caem no proximo quadro."
                } else {
                    "Nenhum certificado ativo com esse fingerprint."
                }
            );
        }
        _ => {
            return Err(
                "uso: tarantula-server pki <init-root|sign-intermediate|init-intermediate|import-intermediate|status|revoke>"
                    .into(),
            );
        }
    }
    Ok(())
}

async fn recovery_database() -> Result<sqlx::PgPool, Box<dyn Error>> {
    crate::runtime_guard::connect_recovery(&env::var("TARANTULA_RECOVERY_DATABASE_URL")?, 1).await
}
