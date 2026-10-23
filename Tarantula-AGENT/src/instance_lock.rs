//! Instancia unica por `state_dir`: bloqueio exclusivo do arquivo `agent.lock`
//! (`File::try_lock`: flock no Unix, LockFileEx no Windows), mantido enquanto
//! o objeto viver. O sistema operacional o libera se o processo morrer, entao
//! `kill -9` nao deixa trava presa. Dois processos sobre o mesmo spool/identidade
//! corromperiam o estado; por isso `run`, `init` (e o futuro `enroll`) adquirem
//! a trava ANTES de ler segredo, identidade ou spool.

use std::{
    fs::{self, File, OpenOptions, TryLockError},
    path::Path,
};

const LOCK_FILE: &str = "agent.lock";

#[derive(Debug, Eq, PartialEq)]
pub enum LockError {
    /// Outro processo AGENT usa este `state_dir`.
    Busy,
    /// Diretorio inexistente, arquivo de trava e link/tipo inesperado, ou E/S falhou.
    Unavailable,
}

impl std::fmt::Display for LockError {
    fn fmt(&self, formatter: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        formatter.write_str(match self {
            Self::Busy => "another AGENT process is using this state directory",
            Self::Unavailable => "state directory lock is unavailable",
        })
    }
}

impl std::error::Error for LockError {}

/// Segura a trava ate ser descartado.
#[derive(Debug)]
pub struct InstanceLock {
    _file: File,
}

impl InstanceLock {
    pub fn acquire(state_dir: &Path) -> Result<Self, LockError> {
        let path = state_dir.join(LOCK_FILE);
        match fs::symlink_metadata(&path) {
            Ok(metadata) if metadata.file_type().is_symlink() || !metadata.is_file() => {
                return Err(LockError::Unavailable);
            }
            Ok(_) => {}
            Err(error) if error.kind() == std::io::ErrorKind::NotFound => {}
            Err(_) => return Err(LockError::Unavailable),
        }
        let mut options = OpenOptions::new();
        options.read(true).write(true).create(true).truncate(false);
        #[cfg(unix)]
        std::os::unix::fs::OpenOptionsExt::mode(&mut options, 0o600);
        let file = options.open(&path).map_err(|_| LockError::Unavailable)?;
        match file.try_lock() {
            Ok(()) => Ok(Self { _file: file }),
            Err(TryLockError::WouldBlock) => Err(LockError::Busy),
            Err(TryLockError::Error(_)) => Err(LockError::Unavailable),
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn second_holder_is_refused_until_the_first_is_dropped() {
        let dir = tempfile::tempdir().unwrap();
        let first = InstanceLock::acquire(dir.path()).unwrap();
        assert_eq!(
            InstanceLock::acquire(dir.path()).unwrap_err(),
            LockError::Busy
        );
        drop(first);
        InstanceLock::acquire(dir.path()).unwrap();
    }

    #[test]
    fn different_state_directories_do_not_conflict() {
        let a = tempfile::tempdir().unwrap();
        let b = tempfile::tempdir().unwrap();
        let _a = InstanceLock::acquire(a.path()).unwrap();
        InstanceLock::acquire(b.path()).unwrap();
    }

    #[test]
    fn missing_directory_and_non_regular_lock_file_are_unavailable() {
        let dir = tempfile::tempdir().unwrap();
        assert_eq!(
            InstanceLock::acquire(&dir.path().join("absent")).unwrap_err(),
            LockError::Unavailable
        );
        fs::create_dir(dir.path().join(LOCK_FILE)).unwrap();
        assert_eq!(
            InstanceLock::acquire(dir.path()).unwrap_err(),
            LockError::Unavailable
        );
    }
}
