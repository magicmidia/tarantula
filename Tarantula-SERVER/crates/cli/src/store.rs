//! Perfis e armazenamento protegido da credencial (P-60, PROVISORIO). `profiles.json` nao e segredo, mas adulterar o
//! endereco do SERVER desvia o token: nasce 0600 tambem. A credencial leva dentro a origem para a qual foi
//! emitida e a CLI recusa envia-la a outra (o `api-client` confere).
//!
//! - Windows: DPAPI (`CurrentUser`), como o AGENT (`key_provider.rs`).
//! - Unix: arquivo 0600 em diretorio 0700, criado com `O_EXCL` e modo 0600 desde a criacao e gravado por
//!   *atomic replace* com `fsync` do arquivo e do diretorio; a leitura e RECUSADA se o modo, o dono ou o tipo
//!   estiverem fora do esperado. `systemd-creds` e opcional por perfil e falha fechada (nunca cai em arquivo
//!   sozinho).
//! - Arquivo de segredo dado de fora (`--token-file`, `--secret-file`): em Unix, sem bit de grupo/outros e do
//!   usuario ou de root (segredo montado por Kubernetes/Docker); em Windows a ACL NAO e examinada (melhor esforco
//!   declarado no contrato).
//!
//! DPAPI e o arquivo 0600 protegem contra outro usuario e contra a copia do arquivo; NAO contra codigo rodando
//! como o mesmo usuario (limite do proprio mecanismo).

use std::{
    collections::BTreeMap,
    fs,
    io::Write,
    path::{Path, PathBuf},
    sync::atomic::{AtomicU64, Ordering},
};

use serde::{Deserialize, Serialize};
use tarantula_api_client::Secret;
use zeroize::Zeroizing;

use crate::{error::CliError, io::MAX_SECRET_BYTES};

#[derive(Debug, Default, Deserialize, Serialize)]
pub struct Profiles {
    #[serde(default)]
    pub default: Option<String>,
    #[serde(default)]
    pub profiles: BTreeMap<String, Profile>,
}

#[derive(Clone, Debug, Deserialize, Serialize)]
pub struct Profile {
    pub server: String,
    #[serde(default)]
    pub ca_file: Option<String>,
    #[serde(default)]
    pub organization: Option<String>,
    pub credential_store: String,
}

/// O que se guarda: a credencial, a origem para a qual ela vale e quando acaba (informativo).
#[derive(Debug, Deserialize, Serialize)]
pub struct Stored {
    pub origin: String,
    /// `session` ou `service_token`.
    pub kind: String,
    pub credential: Secret,
    #[serde(default)]
    pub expires_at_unix_seconds: Option<i64>,
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum StoreKind {
    Dpapi,
    File,
    SystemdCreds,
}

impl StoreKind {
    pub fn parse(text: &str) -> Result<Self, CliError> {
        match text {
            "dpapi" if cfg!(windows) => Ok(Self::Dpapi),
            "file" if cfg!(unix) => Ok(Self::File),
            "systemd-creds" if cfg!(unix) => Ok(Self::SystemdCreds),
            _ => Err(CliError::Input(format!(
                "armazenamento de credencial '{}' indisponível nesta plataforma (use {})",
                crate::render::clean(text),
                if cfg!(windows) {
                    "dpapi"
                } else {
                    "file ou systemd-creds"
                }
            ))),
        }
    }

    pub fn name(self) -> &'static str {
        match self {
            Self::Dpapi => "dpapi",
            Self::File => "file",
            Self::SystemdCreds => "systemd-creds",
        }
    }

    pub fn platform_default() -> Self {
        if cfg!(windows) {
            Self::Dpapi
        } else {
            Self::File
        }
    }

    fn file_name(self, profile: &str) -> String {
        match self {
            Self::Dpapi => format!("credentials.{profile}.dat"),
            Self::File => format!("credentials.{profile}.json"),
            Self::SystemdCreds => format!("credentials.{profile}.cred"),
        }
    }
}

/// `[a-z0-9][a-z0-9_-]{0,31}`: o nome entra em nome de arquivo.
pub fn valid_profile_name(name: &str) -> bool {
    let mut chars = name.chars();
    matches!(chars.next(), Some(c) if c.is_ascii_lowercase() || c.is_ascii_digit())
        && name.len() <= 32
        && chars.all(|c| c.is_ascii_lowercase() || c.is_ascii_digit() || c == '-' || c == '_')
}

/// Sem bit de grupo ou de outros.
pub fn mode_is_private(mode: u32) -> bool {
    mode & 0o077 == 0
}

/// O dono aceito de um arquivo: o usuario que roda a CLI e, so quando o segredo vem de fora (`allow_root`: montado
/// por Kubernetes/Docker como arquivo de root), o root. Os arquivos do proprio armazenamento nunca sao de root.
pub fn owner_is_trusted(uid: u32, euid: u32, allow_root: bool) -> bool {
    uid == euid || (allow_root && uid == 0)
}

fn insecure(what: &str) -> CliError {
    CliError::StoreInsecure(format!(
        "{what}: permissão larga ou dono diferente; recusado (corrija com chmod 600/700 ou apague e execute `tarantula login` de novo)"
    ))
}

// ---- arquivos privados -------------------------------------------------------------------------------------

#[cfg(unix)]
fn check_dir(dir: &Path) -> Result<(), CliError> {
    use std::os::unix::fs::MetadataExt;
    let meta = fs::symlink_metadata(dir)
        .map_err(|e| CliError::Input(format!("diretório de configuração ilegível: {e}")))?;
    // SAFETY: `geteuid` nao tem pre-condicao nem efeito.
    let euid = unsafe { libc::geteuid() };
    if !meta.is_dir() || !mode_is_private(meta.mode()) || meta.uid() != euid {
        return Err(insecure("diretório de configuração"));
    }
    Ok(())
}

#[cfg(unix)]
fn ensure_private_dir(dir: &Path) -> Result<(), CliError> {
    use std::os::unix::fs::DirBuilderExt;
    if !dir.exists() {
        fs::DirBuilder::new()
            .recursive(true)
            .mode(0o700)
            .create(dir)
            .map_err(|e| {
                CliError::Input(format!(
                    "não foi possível criar o diretório de configuração: {e}"
                ))
            })?;
    }
    check_dir(dir)
}

#[cfg(windows)]
fn ensure_private_dir(dir: &Path) -> Result<(), CliError> {
    fs::create_dir_all(dir).map_err(|e| {
        CliError::Input(format!(
            "não foi possível criar o diretório de configuração: {e}"
        ))
    })
}

static TEMP: AtomicU64 = AtomicU64::new(0);

/// Escreve `bytes` em `dir/name` por *atomic replace*: o temporario nasce 0600 (`O_EXCL`), nunca existe com modo
/// mais largo e nao segue link simbolico.
pub fn write_private(dir: &Path, name: &str, bytes: &[u8]) -> Result<(), CliError> {
    ensure_private_dir(dir)?;
    let temp = dir.join(format!(
        ".{name}.{}.{}.tmp",
        std::process::id(),
        TEMP.fetch_add(1, Ordering::Relaxed)
    ));
    let mut options = fs::OpenOptions::new();
    options.write(true).create_new(true);
    #[cfg(unix)]
    {
        use std::os::unix::fs::OpenOptionsExt;
        options.mode(0o600);
    }
    let write = || -> std::io::Result<()> {
        let mut file = options.open(&temp)?;
        file.write_all(bytes)?;
        file.sync_all()?;
        fs::rename(&temp, dir.join(name))?;
        sync_dir(dir)
    };
    write().map_err(|error| {
        let _ = fs::remove_file(&temp);
        CliError::Input(format!("não foi possível gravar {name}: {error}"))
    })
}

/// Torna duravel o `rename` (sem isto, uma queda de energia logo depois pode deixar o nome antigo). Windows nao
/// abre diretorio como arquivo: o `rename` de la fica como esta.
#[cfg(unix)]
fn sync_dir(dir: &Path) -> std::io::Result<()> {
    fs::File::open(dir)?.sync_all()
}

#[cfg(not(unix))]
fn sync_dir(_dir: &Path) -> std::io::Result<()> {
    Ok(())
}

/// Le um arquivo de segredo dado de fora (`--token-file`, `--secret-file`), regular, de ate 64 KiB. Em Unix recusa
/// (`credential_store_insecure`) o que tem modo largo, dono que nao e o usuario nem root, ou e link simbolico. Em
/// Windows confere so que e um arquivo regular: a ACL nao e examinada (melhor esforco declarado no contrato).
pub fn read_private(path: &Path) -> Result<Zeroizing<Vec<u8>>, CliError> {
    read_file(path, true)
}

/// O mesmo para os arquivos do armazenamento (`profiles.json`, credenciais): so do proprio usuario.
fn read_own(path: &Path) -> Result<Zeroizing<Vec<u8>>, CliError> {
    read_file(path, false)
}

fn read_file(path: &Path, allow_root: bool) -> Result<Zeroizing<Vec<u8>>, CliError> {
    #[cfg(not(unix))]
    let _ = allow_root;
    let mut options = fs::OpenOptions::new();
    options.read(true);
    #[cfg(unix)]
    {
        use std::os::unix::fs::OpenOptionsExt;
        // `O_NONBLOCK`: um FIFO nao trava a abertura (e depois nao passa por `is_file`).
        options.custom_flags(libc::O_NOFOLLOW | libc::O_NONBLOCK);
    }
    let file = options.open(path).map_err(|error| match error.kind() {
        std::io::ErrorKind::NotFound => CliError::Input("arquivo não encontrado".into()),
        _ if cfg!(unix) => insecure("arquivo de segredo (link simbólico ou ilegível)"),
        _ => CliError::Input(format!("arquivo ilegível: {error}")),
    })?;
    let meta = file
        .metadata()
        .map_err(|e| CliError::Input(format!("arquivo ilegível: {e}")))?;
    if !meta.is_file() {
        return Err(CliError::Input("o caminho não é um arquivo regular".into()));
    }
    #[cfg(unix)]
    {
        use std::os::unix::fs::MetadataExt;
        // SAFETY: `geteuid` nao tem pre-condicao nem efeito.
        let euid = unsafe { libc::geteuid() };
        if !mode_is_private(meta.mode()) || !owner_is_trusted(meta.uid(), euid, allow_root) {
            return Err(insecure("arquivo de segredo"));
        }
    }
    use std::io::Read;
    let mut data = Zeroizing::new(Vec::new());
    file.take(MAX_SECRET_BYTES as u64 + 1)
        .read_to_end(&mut data)
        .map_err(|e| CliError::Input(format!("arquivo ilegível: {e}")))?;
    if data.len() > MAX_SECRET_BYTES {
        return Err(CliError::Input("arquivo maior que 64 KiB".into()));
    }
    Ok(data)
}

// ---- perfis ------------------------------------------------------------------------------------------------

const PROFILES_FILE: &str = "profiles.json";

pub fn load_profiles(dir: &Path) -> Result<Profiles, CliError> {
    let path = dir.join(PROFILES_FILE);
    if !path.exists() {
        return Ok(Profiles::default());
    }
    let bytes = read_own(&path)?;
    serde_json::from_slice(&bytes).map_err(|_| CliError::Input("profiles.json inválido".into()))
}

pub fn save_profiles(dir: &Path, profiles: &Profiles) -> Result<(), CliError> {
    let bytes = serde_json::to_vec_pretty(profiles)
        .map_err(|_| CliError::Internal("profiles.json".into()))?;
    write_private(dir, PROFILES_FILE, &bytes)
}

// ---- credenciais -------------------------------------------------------------------------------------------

pub fn save_credential(
    dir: &Path,
    profile: &str,
    kind: StoreKind,
    stored: &Stored,
) -> Result<(), CliError> {
    let plain = Zeroizing::new(
        serde_json::to_vec(stored)
            .map_err(|_| CliError::Internal("credencial não serializável".into()))?,
    );
    let blob: Vec<u8> = match kind {
        StoreKind::File => plain.to_vec(),
        StoreKind::Dpapi => protect(&plain)?,
        StoreKind::SystemdCreds => systemd_creds("encrypt", &plain)?,
    };
    write_private(dir, &kind.file_name(profile), &blob)
}

pub fn load_credential(
    dir: &Path,
    profile: &str,
    kind: StoreKind,
) -> Result<Option<Stored>, CliError> {
    let path = dir.join(kind.file_name(profile));
    if !path.exists() {
        return Ok(None);
    }
    let blob = read_own(&path)?;
    let plain: Zeroizing<Vec<u8>> = match kind {
        StoreKind::File => blob,
        StoreKind::Dpapi => unprotect(&blob)?,
        StoreKind::SystemdCreds => Zeroizing::new(systemd_creds("decrypt", &blob)?),
    };
    serde_json::from_slice(&plain)
        .map(Some)
        .map_err(|_| CliError::StoreInsecure("credencial armazenada ilegível ou adulterada; apague e execute `tarantula login` de novo".into()))
}

/// Apaga a credencial do perfil em todas as formas de armazenamento.
pub fn forget_credential(dir: &Path, profile: &str) -> Result<(), CliError> {
    for kind in [StoreKind::Dpapi, StoreKind::File, StoreKind::SystemdCreds] {
        let path = dir.join(kind.file_name(profile));
        match fs::remove_file(&path) {
            Ok(()) => {}
            Err(e) if e.kind() == std::io::ErrorKind::NotFound => {}
            Err(e) => {
                return Err(CliError::Input(format!(
                    "não foi possível apagar a credencial: {e}"
                )));
            }
        }
    }
    Ok(())
}

pub fn credential_path(dir: &Path, profile: &str, kind: StoreKind) -> PathBuf {
    dir.join(kind.file_name(profile))
}

// ---- DPAPI (Windows) ---------------------------------------------------------------------------------------

#[cfg(windows)]
fn protect(plain: &[u8]) -> Result<Vec<u8>, CliError> {
    dpapi(plain, true).map(|z| z.to_vec())
}

#[cfg(windows)]
fn unprotect(blob: &[u8]) -> Result<Zeroizing<Vec<u8>>, CliError> {
    dpapi(blob, false)
}

#[cfg(not(windows))]
fn protect(_plain: &[u8]) -> Result<Vec<u8>, CliError> {
    Err(CliError::Input("DPAPI só existe no Windows".into()))
}

#[cfg(not(windows))]
fn unprotect(_blob: &[u8]) -> Result<Zeroizing<Vec<u8>>, CliError> {
    Err(CliError::Input("DPAPI só existe no Windows".into()))
}

#[cfg(windows)]
fn dpapi(input: &[u8], protect: bool) -> Result<Zeroizing<Vec<u8>>, CliError> {
    use windows_sys::Win32::{
        Foundation::LocalFree,
        Security::Cryptography::{
            CRYPT_INTEGER_BLOB, CRYPTPROTECT_UI_FORBIDDEN, CryptProtectData, CryptUnprotectData,
        },
    };
    const ENTROPY: &[u8] = b"tarantula-cli/credential/v1";
    let failed = || {
        CliError::StoreInsecure(
            "DPAPI recusou a credencial (outro usuário, outra máquina ou arquivo adulterado)"
                .into(),
        )
    };
    if input.is_empty() || u32::try_from(input.len()).is_err() {
        return Err(failed());
    }
    let input_blob = CRYPT_INTEGER_BLOB {
        cbData: input.len() as u32,
        pbData: input.as_ptr() as *mut u8,
    };
    let entropy_blob = CRYPT_INTEGER_BLOB {
        cbData: ENTROPY.len() as u32,
        pbData: ENTROPY.as_ptr() as *mut u8,
    };
    let mut output = CRYPT_INTEGER_BLOB::default();
    // SAFETY: os blobs apontam para memoria viva durante a chamada; `output` e liberado com `LocalFree` abaixo.
    let success = unsafe {
        if protect {
            CryptProtectData(
                &input_blob,
                std::ptr::null(),
                &entropy_blob,
                std::ptr::null(),
                std::ptr::null(),
                CRYPTPROTECT_UI_FORBIDDEN,
                &mut output,
            )
        } else {
            CryptUnprotectData(
                &input_blob,
                std::ptr::null_mut(),
                &entropy_blob,
                std::ptr::null(),
                std::ptr::null(),
                CRYPTPROTECT_UI_FORBIDDEN,
                &mut output,
            )
        }
    };
    if success == 0 {
        return Err(failed());
    }
    if output.pbData.is_null() || output.cbData == 0 {
        if !output.pbData.is_null() {
            // SAFETY: ponteiro devolvido pela API.
            unsafe { LocalFree(output.pbData.cast()) };
        }
        return Err(failed());
    }
    // SAFETY: a API garante `cbData` bytes validos em `pbData`.
    let slice = unsafe { std::slice::from_raw_parts_mut(output.pbData, output.cbData as usize) };
    let bytes = Zeroizing::new(slice.to_vec());
    if !protect {
        use zeroize::Zeroize;
        slice.zeroize();
    }
    // SAFETY: ponteiro devolvido pela API.
    unsafe { LocalFree(output.pbData.cast()) };
    Ok(bytes)
}

// ---- systemd-creds (Unix) ----------------------------------------------------------------------------------

/// Sem shell, sem ambiente, caminho absoluto, segredo por stdin/stdout. Se nao existe ou falha, e erro: nunca cai
/// em arquivo. NAO provado aqui (sem systemd no ambiente de desenvolvimento).
#[cfg(unix)]
fn systemd_creds(verb: &str, input: &[u8]) -> Result<Vec<u8>, CliError> {
    use std::process::{Command, Stdio};
    let exe = ["/usr/bin/systemd-creds", "/bin/systemd-creds"]
        .into_iter()
        .find(|p| Path::new(p).is_file())
        .ok_or_else(|| CliError::Input("systemd-creds não está instalado".into()))?;
    let failed = || {
        CliError::Input("systemd-creds falhou (versão sem --user ou serviço indisponível)".into())
    };
    let mut child = Command::new(exe)
        .args([verb, "--user", "--name=tarantula-cli", "-", "-"])
        .env_clear()
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .stderr(Stdio::null())
        .spawn()
        .map_err(|_| failed())?;
    child
        .stdin
        .take()
        .ok_or_else(failed)?
        .write_all(input)
        .map_err(|_| failed())?;
    let output = child.wait_with_output().map_err(|_| failed())?;
    if output.status.success() {
        Ok(output.stdout)
    } else {
        Err(failed())
    }
}

#[cfg(not(unix))]
fn systemd_creds(_verb: &str, _input: &[u8]) -> Result<Vec<u8>, CliError> {
    Err(CliError::Input("systemd-creds só existe em Linux".into()))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn only_a_mode_without_group_or_other_bits_is_private() {
        assert!(mode_is_private(0o100600));
        assert!(mode_is_private(0o40700));
        for wide in [0o100644, 0o100640, 0o100604, 0o100660, 0o40755, 0o100666] {
            assert!(!mode_is_private(wide), "{wide:o}");
        }
    }

    #[test]
    fn only_the_user_or_root_for_a_mounted_secret_owns_a_secret_file() {
        // O usuario 1000 roda a CLI.
        assert!(owner_is_trusted(1000, 1000, false));
        assert!(owner_is_trusted(1000, 1000, true));
        // Outro usuario comum: nunca.
        assert!(!owner_is_trusted(1001, 1000, false));
        assert!(!owner_is_trusted(1001, 1000, true));
        // Root: so em segredo montado de fora, nunca no armazenamento da propria CLI.
        assert!(owner_is_trusted(0, 1000, true));
        assert!(!owner_is_trusted(0, 1000, false));
    }

    #[test]
    fn profile_names_are_safe_file_names() {
        for good in ["prod", "lab-1", "a_b", "0x"] {
            assert!(valid_profile_name(good), "{good}");
        }
        for bad in ["", "-x", "A", "a/b", "..", "a b", "a.b", &"x".repeat(33)] {
            assert!(!valid_profile_name(bad), "{bad}");
        }
    }

    fn sample() -> Stored {
        Stored {
            origin: "https://tarantula.example".into(),
            kind: "session".into(),
            credential: Secret::new("a".repeat(64)),
            expires_at_unix_seconds: Some(1),
        }
    }

    #[cfg(windows)]
    #[test]
    fn dpapi_blob_does_not_contain_the_token_and_reads_back() {
        let dir = tempfile::tempdir().unwrap();
        let planted = format!("tsa_{}", "7".repeat(64));
        let mut stored = sample();
        stored.credential = Secret::new(planted.clone());
        save_credential(dir.path(), "prod", StoreKind::Dpapi, &stored).unwrap();
        let blob = fs::read(credential_path(dir.path(), "prod", StoreKind::Dpapi)).unwrap();
        assert!(
            !blob.windows(planted.len()).any(|w| w == planted.as_bytes()),
            "token em claro no blob"
        );
        let back = load_credential(dir.path(), "prod", StoreKind::Dpapi)
            .unwrap()
            .unwrap();
        assert_eq!(back.credential.expose(), planted);
        assert_eq!(back.origin, "https://tarantula.example");
        // Controle positivo: o mesmo conteudo em texto (o armazenamento `file`) ACHA o token.
        let plain = serde_json::to_vec(&stored).unwrap();
        assert!(
            plain
                .windows(planted.len())
                .any(|w| w == planted.as_bytes())
        );
        // Adulterado: recusado.
        let path = credential_path(dir.path(), "prod", StoreKind::Dpapi);
        let mut bytes = fs::read(&path).unwrap();
        let last = bytes.len() - 1;
        bytes[last] ^= 0xff;
        fs::write(&path, bytes).unwrap();
        assert!(matches!(
            load_credential(dir.path(), "prod", StoreKind::Dpapi),
            Err(CliError::StoreInsecure(_))
        ));
    }

    /// Roda no Linux (checklist em docs/desenvolvimento/CLI-LINUX-VERIFICACAO.md); nunca compilou no Windows.
    #[cfg(unix)]
    #[test]
    fn a_secret_file_is_refused_when_wide_or_a_link_and_a_linked_config_dir_is_refused() {
        use std::os::unix::fs::{PermissionsExt, symlink};
        let root = tempfile::tempdir().unwrap();
        let file = root.path().join("token.txt");
        fs::write(
            &file, "tsa_x
",
        )
        .unwrap();
        fs::set_permissions(&file, fs::Permissions::from_mode(0o600)).unwrap();
        // Controle positivo: 0600 e do usuario e lido (o 0400 de um segredo montado tambem).
        assert!(read_private(&file).is_ok());
        fs::set_permissions(&file, fs::Permissions::from_mode(0o400)).unwrap();
        assert!(read_private(&file).is_ok());
        fs::set_permissions(&file, fs::Permissions::from_mode(0o644)).unwrap();
        assert!(matches!(
            read_private(&file),
            Err(CliError::StoreInsecure(_))
        ));
        // Link simbolico de arquivo (mesmo apontando para um 0600 valido): recusado.
        fs::set_permissions(&file, fs::Permissions::from_mode(0o600)).unwrap();
        let link = root.path().join("link.txt");
        symlink(&file, &link).unwrap();
        assert!(matches!(
            read_private(&link),
            Err(CliError::StoreInsecure(_))
        ));
        // Link simbolico no lugar do diretorio de configuracao: recusado ao gravar.
        let real = root.path().join("real");
        fs::create_dir(&real).unwrap();
        fs::set_permissions(&real, fs::Permissions::from_mode(0o700)).unwrap();
        let linked = root.path().join("cfg");
        symlink(&real, &linked).unwrap();
        assert!(matches!(
            save_credential(&linked, "prod", StoreKind::File, &sample()),
            Err(CliError::StoreInsecure(_))
        ));
        assert!(
            fs::read_dir(&real).unwrap().next().is_none(),
            "nada pode ser gravado atras do link"
        );
    }

    #[cfg(unix)]
    #[test]
    fn the_file_store_is_born_private_and_a_wide_mode_is_refused() {
        use std::os::unix::fs::PermissionsExt;
        let root = tempfile::tempdir().unwrap();
        let dir = root.path().join("cfg");
        save_credential(&dir, "prod", StoreKind::File, &sample()).unwrap();
        let path = credential_path(&dir, "prod", StoreKind::File);
        assert_eq!(
            fs::metadata(&path).unwrap().permissions().mode() & 0o777,
            0o600
        );
        assert_eq!(
            fs::metadata(&dir).unwrap().permissions().mode() & 0o777,
            0o700
        );
        // Controle positivo: com 0600 e lido.
        assert!(
            load_credential(&dir, "prod", StoreKind::File)
                .unwrap()
                .is_some()
        );
        fs::set_permissions(&path, fs::Permissions::from_mode(0o644)).unwrap();
        assert!(matches!(
            load_credential(&dir, "prod", StoreKind::File),
            Err(CliError::StoreInsecure(_))
        ));
        fs::set_permissions(&path, fs::Permissions::from_mode(0o600)).unwrap();
        fs::set_permissions(&dir, fs::Permissions::from_mode(0o755)).unwrap();
        assert!(matches!(
            save_credential(&dir, "prod", StoreKind::File, &sample()),
            Err(CliError::StoreInsecure(_))
        ));
    }
}
