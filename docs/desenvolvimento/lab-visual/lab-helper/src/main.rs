//! Auxiliar do laboratório visual: faz o que o bootstrap interativo do SERVER faz, mas sem TTY,
//! usando as mesmas funções do produto (hash Argon2id, cifra do TOTP, lista assinada, bootstrap_finish).
//! O primeiro material de recuperação (DEC-097) é gerado aqui como no console real, mas em vez de ser
//! exibido é gravado no arquivo de LAB_RECOVERY_MATERIAL_FILE (dentro de .local/lab, ignorado pelo Git).
//! Todos os dados são sintéticos; segredos chegam por variável de ambiente e nunca são impressos.
use std::{env, error::Error, fs, path::PathBuf, process};

use ring::{
    digest,
    rand::SystemRandom,
    signature::{Ed25519KeyPair, KeyPair},
};
use sqlx::postgres::PgPoolOptions;
use tarantula_server::{
    blocked_passwords::SignedPasswordBlocklist,
    bootstrap::load_encryption_key,
    credentials::{encrypt_totp_secret, hash_password},
    recovery_material::RecoveryMaterial,
};
use totp_rs::Secret;

// Senhas sintéticas que o laboratório declara bloqueadas, só para a lista assinada não ser vazia.
const BLOCKED_SAMPLES: [&str; 3] = [
    "synthetic-blocked-password-aaa",
    "synthetic-blocked-password-bbb",
    "synthetic-blocked-password-ccc",
];

#[tokio::main]
async fn main() {
    let result = match env::args().nth(1).as_deref() {
        Some("blocklist") => blocklist(),
        Some("bootstrap-admin") => bootstrap_admin().await,
        _ => Err("uso: tarantula-lab-helper <blocklist DIR|bootstrap-admin>".into()),
    };
    if let Err(error) = result {
        eprintln!("lab-helper: {error}");
        process::exit(1);
    }
}

fn hex(bytes: &[u8]) -> String {
    bytes.iter().map(|byte| format!("{byte:02x}")).collect()
}

/// Gera um par Ed25519 descartável, assina a lista e descarta a chave privada; imprime só a pública.
fn blocklist() -> Result<(), Box<dyn Error>> {
    let dir = PathBuf::from(env::args().nth(2).ok_or("informe o diretório de saída")?);
    let rng = SystemRandom::new();
    let pkcs8 = Ed25519KeyPair::generate_pkcs8(&rng).map_err(|_| "RNG indisponível")?;
    let pair = Ed25519KeyPair::from_pkcs8(pkcs8.as_ref()).map_err(|_| "par inválido")?;
    let mut hashes: Vec<String> = BLOCKED_SAMPLES
        .iter()
        .map(|sample| hex(digest::digest(&digest::SHA256, sample.as_bytes()).as_ref()))
        .collect();
    hashes.sort();
    hashes.dedup();
    let contents = format!("{}\n", hashes.join("\n"));
    fs::create_dir_all(&dir)?;
    fs::write(dir.join("blocklist.txt"), contents.as_bytes())?;
    fs::write(dir.join("blocklist.txt.sig"), pair.sign(contents.as_bytes()).as_ref())?;
    println!("{}", hex(pair.public_key().as_ref()));
    Ok(())
}

fn required(name: &str) -> Result<String, Box<dyn Error>> {
    env::var(name).map_err(|_| format!("variável {name} ausente").into())
}

async fn bootstrap_admin() -> Result<(), Box<dyn Error>> {
    let url = required("LAB_DATABASE_URL")?;
    if !url.contains("@127.0.0.1:") {
        return Err("o laboratório só aceita PostgreSQL em 127.0.0.1".into());
    }
    let username = required("LAB_ADMIN_USERNAME")?.to_ascii_lowercase();
    let display_name = required("LAB_ADMIN_DISPLAY_NAME")?;
    let password = zeroize::Zeroizing::new(required("LAB_ADMIN_PASSWORD")?);
    let secret = Secret::try_from_base32(required("LAB_ADMIN_TOTP_BASE32")?)
        .map_err(|_| "TOTP base32 inválido")?;
    let secret = zeroize::Zeroizing::new(secret.as_bytes().to_vec());
    let key = load_encryption_key()?;
    let material_file = PathBuf::from(required("LAB_RECOVERY_MATERIAL_FILE")?);

    let database = PgPoolOptions::new()
        .max_connections(1)
        .after_connect(|connection, _| {
            Box::pin(async move {
                sqlx::query("SET ROLE tarantula_runtime").execute(connection).await?;
                Ok(())
            })
        })
        .connect(&url)
        .await?;
    let status: (bool, i32, i32) = sqlx::query_as("SELECT * FROM tarantula.bootstrap_status()")
        .fetch_one(&database)
        .await?;
    if status.0 {
        println!("bootstrap já concluído");
        return Ok(());
    }
    SignedPasswordBlocklist::from_env()
        .map_err(|_| "lista assinada não configurada")?
        .validate(&password)
        .map_err(|_| "senha recusada pela lista assinada")?;
    let password_hash = hash_password(&password).map_err(|_| "senha recusada pela política")?;
    let ciphertext = encrypt_totp_secret(&key, &secret).map_err(|_| "falha ao cifrar TOTP")?;
    let step = std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)?
        .as_secs()
        / 30;
    // O arquivo é gravado ANTES do commit: se o banco recusar, uma nova execução o sobrescreve.
    let material = RecoveryMaterial::generate().map_err(|_| "RNG indisponível")?;
    fs::write(&material_file, format!("{}\n", material.display().as_str()))?;
    sqlx::query("SELECT tarantula.bootstrap_finish($1,$2,$3,$4,$5,$6,$7)")
        .bind(&username)
        .bind("")
        .bind(display_name.trim())
        .bind(&password_hash)
        .bind(ciphertext)
        .bind(step as i64)
        .bind(material.digest().stored().as_bytes().as_slice())
        .execute(&database)
        .await?;
    println!("primeiro administrador criado (material de recuperação gravado em arquivo local)");
    Ok(())
}
