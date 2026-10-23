//! Custodia em repouso das chaves da PKI (PKI-AGENT.md §2).
//!
//! * Chave da INTERMEDIARIA: arquivo no diretorio persistente do SERVER, fora do banco, cifrada
//!   com AES-256-GCM sob uma chave derivada (HKDF, rotulo proprio) de `TARANTULA_PKI_KEY`; o AAD
//!   leva o SHA-256 do SPKI da intermediaria, entao um arquivo trocado por outro nao abre. Protege
//!   dump, backup e disco; NAO protege contra quem controla o processo (limite assumido).
//! * Chave da RAIZ: so existe na maquina offline; cifrada com AES-256-GCM sob uma chave derivada
//!   da senha com argon2id (parametros fixos, no AAD junto do sal).

use std::{
    fs::{self, File, OpenOptions},
    io::{Read, Write},
    path::Path,
};

use argon2::{Algorithm, Argon2, Params, Version};
use ring::{
    aead::{AES_256_GCM, Aad, LessSafeKey, Nonce, UnboundKey},
    hkdf,
    rand::{SecureRandom, SystemRandom},
};
use zeroize::Zeroizing;

use super::PkiError;

const NONCE_LEN: usize = 12;
const TAG_LEN: usize = 16;
const INTERMEDIATE_MAGIC: &[u8; 4] = b"TPK1";
const ROOT_MAGIC: &[u8; 4] = b"TRK1";
const SALT_LEN: usize = 16;
/// argon2id: 64 MiB, 3 passadas, 1 faixa -- a chave da raiz protege 10 anos de emissao.
pub(super) const ROOT_ARGON2_MEMORY_KIB: u32 = 65_536;
pub(super) const ROOT_ARGON2_ITERATIONS: u32 = 3;
pub(super) const ROOT_ARGON2_PARALLELISM: u32 = 1;
const MAX_SEALED_BYTES: u64 = 8 * 1024;
pub(super) const MAX_PUBLIC_BYTES: u64 = 16 * 1024;

fn aes(key: &[u8; 32]) -> Result<LessSafeKey, PkiError> {
    Ok(LessSafeKey::new(
        UnboundKey::new(&AES_256_GCM, key).map_err(|_| PkiError::Crypto)?,
    ))
}

fn seal(
    key: &LessSafeKey,
    header: &[u8],
    aad: &[u8],
    plaintext: &[u8],
) -> Result<Vec<u8>, PkiError> {
    let mut nonce = [0_u8; NONCE_LEN];
    SystemRandom::new()
        .fill(&mut nonce)
        .map_err(|_| PkiError::Crypto)?;
    let mut body = Zeroizing::new(plaintext.to_vec());
    key.seal_in_place_append_tag(
        Nonce::assume_unique_for_key(nonce),
        Aad::from(aad),
        &mut *body,
    )
    .map_err(|_| PkiError::Crypto)?;
    let mut out = Vec::with_capacity(header.len() + NONCE_LEN + body.len());
    out.extend_from_slice(header);
    out.extend_from_slice(&nonce);
    out.extend_from_slice(&body);
    Ok(out)
}

fn open(
    key: &LessSafeKey,
    sealed: &[u8],
    header_len: usize,
    aad: &[u8],
) -> Result<Zeroizing<Vec<u8>>, PkiError> {
    if sealed.len() < header_len + NONCE_LEN + TAG_LEN {
        return Err(PkiError::Sealed);
    }
    let nonce: [u8; NONCE_LEN] = sealed[header_len..header_len + NONCE_LEN]
        .try_into()
        .map_err(|_| PkiError::Sealed)?;
    let mut body = Zeroizing::new(sealed[header_len + NONCE_LEN..].to_vec());
    let length = key
        .open_in_place(
            Nonce::assume_unique_for_key(nonce),
            Aad::from(aad),
            &mut body,
        )
        .map_err(|_| PkiError::Sealed)?
        .len();
    body.truncate(length);
    Ok(body)
}

// ---- intermediaria --------------------------------------------------------------------------

/// Chave AES da custodia da intermediaria, derivada de `TARANTULA_PKI_KEY` com rotulo proprio.
fn intermediate_key(master: &[u8; 32]) -> Result<LessSafeKey, PkiError> {
    let prk = hkdf::Salt::new(hkdf::HKDF_SHA256, b"tarantula/server/pki/v1").extract(master);
    let mut derived = Zeroizing::new([0_u8; 32]);
    prk.expand(
        &[b"tarantula/server/pki/intermediate-key/aes-256-gcm"],
        &AES_256_GCM,
    )
    .and_then(|okm| okm.fill(&mut derived[..]))
    .map_err(|_| PkiError::Crypto)?;
    aes(&derived)
}

fn intermediate_aad(spki_sha256: &[u8; 32]) -> Vec<u8> {
    let mut aad = b"tarantula-server/pki/intermediate-key/v1".to_vec();
    aad.extend_from_slice(spki_sha256);
    aad
}

pub fn seal_intermediate_key(
    master: &[u8; 32],
    pkcs8: &[u8],
    spki_sha256: &[u8; 32],
) -> Result<Vec<u8>, PkiError> {
    seal(
        &intermediate_key(master)?,
        INTERMEDIATE_MAGIC,
        &intermediate_aad(spki_sha256),
        pkcs8,
    )
}

pub fn open_intermediate_key(
    master: &[u8; 32],
    sealed: &[u8],
    spki_sha256: &[u8; 32],
) -> Result<Zeroizing<Vec<u8>>, PkiError> {
    if sealed.get(..INTERMEDIATE_MAGIC.len()) != Some(INTERMEDIATE_MAGIC.as_slice()) {
        return Err(PkiError::Sealed);
    }
    open(
        &intermediate_key(master)?,
        sealed,
        INTERMEDIATE_MAGIC.len(),
        &intermediate_aad(spki_sha256),
    )
}

// ---- raiz -----------------------------------------------------------------------------------

fn root_header(salt: &[u8; SALT_LEN]) -> Vec<u8> {
    let mut header = ROOT_MAGIC.to_vec();
    header.extend_from_slice(&ROOT_ARGON2_MEMORY_KIB.to_be_bytes());
    header.extend_from_slice(&ROOT_ARGON2_ITERATIONS.to_be_bytes());
    header.extend_from_slice(&ROOT_ARGON2_PARALLELISM.to_be_bytes());
    header.extend_from_slice(salt);
    header
}

fn root_key(password: &str, salt: &[u8; SALT_LEN]) -> Result<LessSafeKey, PkiError> {
    let params = Params::new(
        ROOT_ARGON2_MEMORY_KIB,
        ROOT_ARGON2_ITERATIONS,
        ROOT_ARGON2_PARALLELISM,
        Some(32),
    )
    .map_err(|_| PkiError::Crypto)?;
    let mut derived = Zeroizing::new([0_u8; 32]);
    Argon2::new(Algorithm::Argon2id, Version::V0x13, params)
        .hash_password_into(password.as_bytes(), salt, &mut derived[..])
        .map_err(|_| PkiError::Crypto)?;
    aes(&derived)
}

pub fn seal_root_key(password: &str, pkcs8: &[u8]) -> Result<Vec<u8>, PkiError> {
    let mut salt = [0_u8; SALT_LEN];
    SystemRandom::new()
        .fill(&mut salt)
        .map_err(|_| PkiError::Crypto)?;
    let header = root_header(&salt);
    let mut aad = b"tarantula-server/pki/root-key/v1".to_vec();
    aad.extend_from_slice(&header);
    seal(&root_key(password, &salt)?, &header, &aad, pkcs8)
}

pub fn open_root_key(password: &str, sealed: &[u8]) -> Result<Zeroizing<Vec<u8>>, PkiError> {
    let header_len = ROOT_MAGIC.len() + 12 + SALT_LEN;
    if sealed.len() < header_len || sealed[..ROOT_MAGIC.len()] != *ROOT_MAGIC {
        return Err(PkiError::Sealed);
    }
    let salt: [u8; SALT_LEN] = sealed[header_len - SALT_LEN..header_len]
        .try_into()
        .map_err(|_| PkiError::Sealed)?;
    // Os parametros sao constantes: o cabecalho precisa ser exatamente o que seria escrito agora
    // (nenhum custo vindo do arquivo), e vai no AAD.
    if sealed[..header_len] != root_header(&salt)[..] {
        return Err(PkiError::Sealed);
    }
    let mut aad = b"tarantula-server/pki/root-key/v1".to_vec();
    aad.extend_from_slice(&sealed[..header_len]);
    open(&root_key(password, &salt)?, sealed, header_len, &aad)
}

// ---- arquivos ---------------------------------------------------------------------------------

/// Cria um arquivo novo (nunca sobrescreve), modo 0600 no Unix, e sincroniza.
pub fn write_new_private(path: &Path, bytes: &[u8]) -> Result<(), PkiError> {
    write_new(path, bytes, true)
}

/// Mesmo contrato para material publico (certificados, CSR): sem restricao de modo.
pub fn write_new_public(path: &Path, bytes: &[u8]) -> Result<(), PkiError> {
    write_new(path, bytes, false)
}

fn write_new(path: &Path, bytes: &[u8], private: bool) -> Result<(), PkiError> {
    let mut options = OpenOptions::new();
    options.write(true).create_new(true);
    #[cfg(unix)]
    std::os::unix::fs::OpenOptionsExt::mode(&mut options, if private { 0o600 } else { 0o644 });
    #[cfg(not(unix))]
    let _ = private;
    let mut file = options.open(path).map_err(|_| PkiError::File)?;
    file.write_all(bytes)
        .and_then(|()| file.sync_all())
        .map_err(|_| PkiError::File)
}

/// Le um arquivo regular (sem seguir symlink) de ate `limit` bytes. Para material privado, recusa
/// permissao de grupo/outros no Unix. No Windows a ACL do diretorio e do instalador (limite
/// assumido, como no AGENT).
pub fn read_regular(path: &Path, limit: u64, private: bool) -> Result<Vec<u8>, PkiError> {
    let metadata = fs::symlink_metadata(path).map_err(|_| PkiError::File)?;
    if metadata.file_type().is_symlink() || !metadata.is_file() || metadata.len() > limit {
        return Err(PkiError::File);
    }
    #[cfg(unix)]
    if private && std::os::unix::fs::PermissionsExt::mode(&metadata.permissions()) & 0o077 != 0 {
        return Err(PkiError::File);
    }
    #[cfg(not(unix))]
    let _ = private;
    let mut bytes = Vec::with_capacity(metadata.len() as usize);
    File::open(path)
        .and_then(|file| file.take(limit + 1).read_to_end(&mut bytes))
        .map_err(|_| PkiError::File)?;
    if bytes.len() as u64 > limit {
        return Err(PkiError::File);
    }
    Ok(bytes)
}

pub fn read_sealed(path: &Path) -> Result<Vec<u8>, PkiError> {
    read_regular(path, MAX_SEALED_BYTES, true)
}

pub fn read_public(path: &Path) -> Result<Vec<u8>, PkiError> {
    read_regular(path, MAX_PUBLIC_BYTES, false)
}

#[cfg(test)]
mod tests {
    use super::*;

    const KEY: [u8; 32] = [0x11; 32];

    #[test]
    fn intermediate_key_round_trips_and_is_bound_to_key_fingerprint_and_master() {
        let spki = [0xAA; 32];
        let sealed = seal_intermediate_key(&KEY, b"private-key-bytes", &spki).unwrap();
        assert!(
            !sealed
                .windows(17)
                .any(|window| window == b"private-key-bytes")
        );
        assert_eq!(
            open_intermediate_key(&KEY, &sealed, &spki)
                .unwrap()
                .as_slice(),
            b"private-key-bytes"
        );
        // outro fingerprint (AAD), outra chave mestra e adulteracao falham
        assert_eq!(
            open_intermediate_key(&KEY, &sealed, &[0xAB; 32]).unwrap_err(),
            PkiError::Sealed
        );
        assert_eq!(
            open_intermediate_key(&[0x12; 32], &sealed, &spki).unwrap_err(),
            PkiError::Sealed
        );
        for index in 0..sealed.len() {
            let mut forged = sealed.clone();
            forged[index] ^= 1;
            assert!(
                open_intermediate_key(&KEY, &forged, &spki).is_err(),
                "{index}"
            );
        }
        assert!(open_intermediate_key(&KEY, &sealed[..20], &spki).is_err());
        // a mesma chave selada duas vezes difere (nonce aleatorio)
        assert_ne!(
            sealed,
            seal_intermediate_key(&KEY, b"private-key-bytes", &spki).unwrap()
        );
    }

    #[test]
    fn the_pki_key_label_is_independent_of_other_derivations() {
        // Mesma chave mestra, rotulo diferente: nao abre material do outro rotulo.
        let prk =
            hkdf::Salt::new(hkdf::HKDF_SHA256, b"tarantula/server/artifacts/v1").extract(&KEY);
        let mut other = [0_u8; 32];
        prk.expand(&[b"tarantula/server/artifacts/aes-256-gcm"], &AES_256_GCM)
            .and_then(|okm| okm.fill(&mut other))
            .unwrap();
        let sealed = seal(
            &aes(&other).unwrap(),
            INTERMEDIATE_MAGIC,
            &intermediate_aad(&[1; 32]),
            b"x",
        )
        .unwrap();
        assert!(open_intermediate_key(&KEY, &sealed, &[1; 32]).is_err());
    }

    #[test]
    fn root_key_needs_the_exact_password_and_an_untouched_header() {
        let password = "correct horse battery staple";
        let sealed = seal_root_key(password, b"root-private").unwrap();
        assert_eq!(
            open_root_key(password, &sealed).unwrap().as_slice(),
            b"root-private"
        );
        assert_eq!(
            open_root_key("correct horse battery stapl3", &sealed).unwrap_err(),
            PkiError::Sealed
        );
        for index in [0, 5, 20, 30, 40, sealed.len() - 1] {
            let mut forged = sealed.clone();
            forged[index] ^= 1;
            assert!(open_root_key(password, &forged).is_err(), "{index}");
        }
    }

    #[cfg(unix)]
    #[test]
    fn private_files_are_created_0600_never_overwritten_and_wide_ones_are_refused() {
        use std::os::unix::fs::PermissionsExt;
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("k");
        write_new_private(&path, b"abc").unwrap();
        assert_eq!(
            fs::metadata(&path).unwrap().permissions().mode() & 0o777,
            0o600
        );
        assert_eq!(write_new_private(&path, b"x").unwrap_err(), PkiError::File);
        assert_eq!(read_sealed(&path).unwrap(), b"abc");
        fs::set_permissions(&path, fs::Permissions::from_mode(0o640)).unwrap();
        assert_eq!(read_sealed(&path).unwrap_err(), PkiError::File);
    }

    #[test]
    fn oversized_files_and_symlinks_are_refused() {
        let dir = tempfile::tempdir().unwrap();
        let big = dir.path().join("big");
        write_new_public(&big, &vec![0; 20 * 1024]).unwrap();
        assert_eq!(read_public(&big).unwrap_err(), PkiError::File);
        assert_eq!(
            read_public(&dir.path().join("missing")).unwrap_err(),
            PkiError::File
        );
        #[cfg(unix)]
        {
            let link = dir.path().join("link");
            std::os::unix::fs::symlink(&big, &link).unwrap();
            assert_eq!(
                read_regular(&link, 1 << 30, false).unwrap_err(),
                PkiError::File
            );
        }
    }
}
