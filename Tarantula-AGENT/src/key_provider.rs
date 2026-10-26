#[cfg(any(target_os = "linux", test))]
use std::{fs, path::Path};

use ring::hkdf::{self, KeyType, Salt};
use tonic::transport::{Certificate, ClientTlsConfig, Identity};
use zeroize::Zeroizing;

use crate::spool::OrganizationId;

#[cfg(target_os = "linux")]
const CREDENTIAL_NAME: &str = "tarantula-agent-master-key";
const KEY_LEN: usize = 32;
const MAX_PEM_BYTES: usize = 64 * 1024;

#[derive(Debug)]
pub enum KeyProviderError {
    Unavailable,
    InvalidKey,
    InvalidIdentity,
    ProtectionFailed,
}

/// Holds one instance master key and derives a distinct encryption key per
/// organization. The master is supplied by the platform credential provider.
pub struct MasterKeyProvider {
    master_key: Zeroizing<[u8; KEY_LEN]>,
}

/// Public client certificate and zeroizing private key held only in memory.
/// Platform loaders below source the private key from an OS-protected store.
#[derive(Clone)]
pub struct ClientTlsIdentity {
    certificate_pem: Vec<u8>,
    private_key_pem: Zeroizing<Vec<u8>>,
}

impl ClientTlsIdentity {
    pub fn from_pem(
        certificate_pem: Vec<u8>,
        private_key_pem: Zeroizing<Vec<u8>>,
    ) -> Result<Self, KeyProviderError> {
        let key_begin = private_key_pem.starts_with(b"-----BEGIN ");
        let key_type = private_key_pem
            .windows(b"PRIVATE KEY-----".len())
            .any(|part| part == b"PRIVATE KEY-----");
        let key_end = private_key_pem
            .windows(b"-----END ".len())
            .any(|part| part == b"-----END ");
        if certificate_pem.len() > MAX_PEM_BYTES
            || private_key_pem.len() > MAX_PEM_BYTES
            || !certificate_pem
                .windows(b"-----BEGIN CERTIFICATE-----".len())
                .any(|part| part == b"-----BEGIN CERTIFICATE-----")
            || !certificate_pem
                .windows(b"-----END CERTIFICATE-----".len())
                .any(|part| part == b"-----END CERTIFICATE-----")
            || !key_begin
            || !key_type
            || !key_end
        {
            return Err(KeyProviderError::InvalidIdentity);
        }
        Ok(Self {
            certificate_pem,
            private_key_pem,
        })
    }

    pub fn client_tls_config(
        &self,
        root_certificate_pem: &[u8],
        server_name: &str,
    ) -> Result<ClientTlsConfig, KeyProviderError> {
        if root_certificate_pem.len() > MAX_PEM_BYTES
            || !root_certificate_pem
                .windows(b"-----BEGIN CERTIFICATE-----".len())
                .any(|part| part == b"-----BEGIN CERTIFICATE-----")
            || server_name.is_empty()
            || server_name.len() > 253
        {
            return Err(KeyProviderError::InvalidIdentity);
        }
        Ok(ClientTlsConfig::new()
            .ca_certificate(Certificate::from_pem(root_certificate_pem))
            .identity(Identity::from_pem(
                &self.certificate_pem,
                &self.private_key_pem,
            ))
            .domain_name(server_name.to_owned()))
    }
}

struct OutputLength(usize);
impl KeyType for OutputLength {
    fn len(&self) -> usize {
        self.0
    }
}

impl MasterKeyProvider {
    pub fn from_master_key(master_key: Zeroizing<[u8; KEY_LEN]>) -> Self {
        Self { master_key }
    }

    pub fn organization_key(
        &self,
        organization: &OrganizationId,
    ) -> Result<Zeroizing<[u8; KEY_LEN]>, KeyProviderError> {
        self.derive(&[
            b"tarantula-agent/org-key/v1",
            organization.as_str().as_bytes(),
        ])
    }

    /// Key that seals the AGENT's own TLS identity at rest (`identity` module).
    /// Independent from every organization key.
    pub fn identity_seal_key(&self) -> Result<Zeroizing<[u8; KEY_LEN]>, KeyProviderError> {
        self.derive(&[b"tarantula-agent/identity-seal/v1"])
    }

    /// Key that seals the persistent time anchor (`time_anchor` module). Distinct
    /// from the identity and organization keys.
    pub fn time_anchor_seal_key(&self) -> Result<Zeroizing<[u8; KEY_LEN]>, KeyProviderError> {
        self.derive(&[b"tarantula-agent/time-anchor-seal/v1"])
    }

    fn derive(&self, info: &[&[u8]]) -> Result<Zeroizing<[u8; KEY_LEN]>, KeyProviderError> {
        let salt = Salt::new(hkdf::HKDF_SHA256, b"tarantula-agent/org-key-salt/v1");
        let prk = salt.extract(&self.master_key[..]);
        let derived = prk
            .expand(info, OutputLength(KEY_LEN))
            .map_err(|_| KeyProviderError::ProtectionFailed)?;
        let mut key = Zeroizing::new([0_u8; KEY_LEN]);
        derived
            .fill(&mut key[..])
            .map_err(|_| KeyProviderError::ProtectionFailed)?;
        Ok(key)
    }
}

/// Reads the master key delivered by systemd `LoadCredentialEncrypted=`.
/// The environment variable contains only systemd's runtime credential path,
/// never key material.
#[cfg(target_os = "linux")]
pub fn from_systemd_credentials() -> Result<MasterKeyProvider, KeyProviderError> {
    let directory =
        std::env::var_os("CREDENTIALS_DIRECTORY").ok_or(KeyProviderError::Unavailable)?;
    let path = Path::new(&directory).join(CREDENTIAL_NAME);
    from_credential_file(&path)
}

/// Loads a client certificate and private key delivered by systemd
/// LoadCredentialEncrypted=. The key file must not be accessible to group or
/// other users and is wrapped in Zeroizing memory immediately after read.
#[cfg(target_os = "linux")]
pub fn from_systemd_client_identity() -> Result<ClientTlsIdentity, KeyProviderError> {
    let directory =
        std::env::var_os("CREDENTIALS_DIRECTORY").ok_or(KeyProviderError::Unavailable)?;
    from_client_credential_files(Path::new(&directory))
}

#[cfg(any(target_os = "linux", test))]
fn from_credential_file(path: &Path) -> Result<MasterKeyProvider, KeyProviderError> {
    let metadata = fs::symlink_metadata(path).map_err(|_| KeyProviderError::Unavailable)?;
    if metadata.file_type().is_symlink() || !metadata.is_file() || metadata.len() != KEY_LEN as u64
    {
        return Err(KeyProviderError::InvalidKey);
    }
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        if metadata.permissions().mode() & 0o077 != 0 {
            return Err(KeyProviderError::InvalidKey);
        }
    }
    let mut bytes = Zeroizing::new(vec![0_u8; KEY_LEN]);
    std::io::Read::read_exact(
        &mut fs::File::open(path).map_err(|_| KeyProviderError::Unavailable)?,
        &mut bytes[..],
    )
    .map_err(|_| KeyProviderError::Unavailable)?;
    let master: [u8; KEY_LEN] = bytes
        .as_slice()
        .try_into()
        .map_err(|_| KeyProviderError::InvalidKey)?;
    Ok(MasterKeyProvider::from_master_key(Zeroizing::new(master)))
}

#[cfg(any(target_os = "linux", test))]
fn from_client_credential_files(directory: &Path) -> Result<ClientTlsIdentity, KeyProviderError> {
    let directory_metadata =
        fs::symlink_metadata(directory).map_err(|_| KeyProviderError::Unavailable)?;
    if directory_metadata.file_type().is_symlink() || !directory_metadata.is_dir() {
        return Err(KeyProviderError::InvalidIdentity);
    }
    let certificate =
        read_client_credential(&directory.join("tarantula-agent-client-cert.pem"), false)?.to_vec();
    let private_key =
        read_client_credential(&directory.join("tarantula-agent-client-key.pem"), true)?;
    ClientTlsIdentity::from_pem(certificate, private_key)
}

#[cfg(any(target_os = "linux", test))]
fn read_client_credential(
    path: &Path,
    secret: bool,
) -> Result<Zeroizing<Vec<u8>>, KeyProviderError> {
    let metadata = fs::symlink_metadata(path).map_err(|_| KeyProviderError::Unavailable)?;
    if metadata.file_type().is_symlink()
        || !metadata.is_file()
        || metadata.len() > MAX_PEM_BYTES as u64
    {
        return Err(KeyProviderError::InvalidIdentity);
    }
    #[cfg(unix)]
    if secret {
        use std::os::unix::fs::PermissionsExt;
        if metadata.permissions().mode() & 0o077 != 0 {
            return Err(KeyProviderError::InvalidIdentity);
        }
    }
    #[cfg(not(unix))]
    let _ = secret;
    let mut bytes = Zeroizing::new(vec![0_u8; metadata.len() as usize]);
    std::io::Read::read_exact(
        &mut fs::File::open(path).map_err(|_| KeyProviderError::Unavailable)?,
        &mut bytes[..],
    )
    .map_err(|_| KeyProviderError::Unavailable)?;
    Ok(bytes)
}

/// Windows DPAPI protects the instance master key in the service account's
/// security context. The caller persists only the returned ciphertext using
/// the installation's protected data directory.
#[cfg(windows)]
pub mod windows_dpapi {
    use std::slice;

    use windows_sys::Win32::{
        Foundation::LocalFree,
        Security::Cryptography::{
            CRYPT_INTEGER_BLOB, CRYPTPROTECT_UI_FORBIDDEN, CryptProtectData, CryptUnprotectData,
        },
    };
    use zeroize::Zeroize;
    use zeroize::Zeroizing;

    use super::{ClientTlsIdentity, KEY_LEN, KeyProviderError, MasterKeyProvider};

    const ENTROPY: &[u8] = b"tarantula-agent/master-key/v1";
    const CLIENT_IDENTITY_ENTROPY: &[u8] = b"tarantula-agent/client-tls-identity/v1";

    pub fn protect_master_key(master_key: &[u8; KEY_LEN]) -> Result<Vec<u8>, KeyProviderError> {
        Ok(transform(master_key, true)?.to_vec())
    }

    pub fn load_master_key(ciphertext: &[u8]) -> Result<MasterKeyProvider, KeyProviderError> {
        let plaintext = transform(ciphertext, false)?;
        let master: [u8; KEY_LEN] = plaintext
            .as_slice()
            .try_into()
            .map_err(|_| KeyProviderError::InvalidKey)?;
        Ok(MasterKeyProvider::from_master_key(Zeroizing::new(master)))
    }

    /// Protects the certificate/private-key pair as one DPAPI blob. The
    /// caller persists only this ciphertext in the restricted service data dir.
    pub fn protect_client_tls_identity(
        identity: &ClientTlsIdentity,
    ) -> Result<Vec<u8>, KeyProviderError> {
        let certificate_len = u32::try_from(identity.certificate_pem.len())
            .map_err(|_| KeyProviderError::InvalidIdentity)?;
        let key_len = u32::try_from(identity.private_key_pem.len())
            .map_err(|_| KeyProviderError::InvalidIdentity)?;
        let mut plaintext = Zeroizing::new(Vec::with_capacity(
            8 + identity.certificate_pem.len() + identity.private_key_pem.len(),
        ));
        plaintext.extend_from_slice(&certificate_len.to_be_bytes());
        plaintext.extend_from_slice(&key_len.to_be_bytes());
        plaintext.extend_from_slice(&identity.certificate_pem);
        plaintext.extend_from_slice(&identity.private_key_pem);
        Ok(transform_with_entropy(&plaintext, true, CLIENT_IDENTITY_ENTROPY)?.to_vec())
    }

    pub fn load_client_tls_identity(
        ciphertext: &[u8],
    ) -> Result<ClientTlsIdentity, KeyProviderError> {
        let plaintext = transform_with_entropy(ciphertext, false, CLIENT_IDENTITY_ENTROPY)?;
        if plaintext.len() < 8 {
            return Err(KeyProviderError::InvalidIdentity);
        }
        let certificate_len = u32::from_be_bytes(plaintext[..4].try_into().unwrap()) as usize;
        let key_len = u32::from_be_bytes(plaintext[4..8].try_into().unwrap()) as usize;
        let certificate_end = 8_usize
            .checked_add(certificate_len)
            .ok_or(KeyProviderError::InvalidIdentity)?;
        let key_end = certificate_end
            .checked_add(key_len)
            .ok_or(KeyProviderError::InvalidIdentity)?;
        if certificate_len == 0 || key_len == 0 || key_end != plaintext.len() {
            return Err(KeyProviderError::InvalidIdentity);
        }
        let certificate = plaintext[8..certificate_end].to_vec();
        let key = Zeroizing::new(plaintext[certificate_end..key_end].to_vec());
        ClientTlsIdentity::from_pem(certificate, key)
    }

    fn transform(input: &[u8], protect: bool) -> Result<Zeroizing<Vec<u8>>, KeyProviderError> {
        transform_with_entropy(input, protect, ENTROPY)
    }

    fn transform_with_entropy(
        input: &[u8],
        protect: bool,
        entropy: &[u8],
    ) -> Result<Zeroizing<Vec<u8>>, KeyProviderError> {
        if input.is_empty() || input.len() > u32::MAX as usize {
            return Err(KeyProviderError::InvalidKey);
        }
        let input_blob = CRYPT_INTEGER_BLOB {
            cbData: input.len() as u32,
            pbData: input.as_ptr() as *mut u8,
        };
        let entropy_blob = CRYPT_INTEGER_BLOB {
            cbData: entropy.len() as u32,
            pbData: entropy.as_ptr() as *mut u8,
        };
        let mut output = CRYPT_INTEGER_BLOB::default();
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
            return Err(KeyProviderError::ProtectionFailed);
        }
        if output.pbData.is_null() || output.cbData == 0 {
            if !output.pbData.is_null() {
                unsafe {
                    LocalFree(output.pbData.cast());
                }
            }
            return Err(KeyProviderError::ProtectionFailed);
        }
        let output_slice =
            unsafe { slice::from_raw_parts_mut(output.pbData, output.cbData as usize) };
        let bytes = Zeroizing::new(output_slice.to_vec());
        if !protect {
            output_slice.zeroize();
        }
        unsafe {
            LocalFree(output.pbData.cast());
        }
        Ok(bytes)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn organization_keys_are_stable_and_separated() {
        let provider = MasterKeyProvider::from_master_key(Zeroizing::new([0x31; KEY_LEN]));
        let a = provider
            .organization_key(&OrganizationId::new("org-a").unwrap())
            .unwrap();
        let again = provider
            .organization_key(&OrganizationId::new("org-a").unwrap())
            .unwrap();
        let b = provider
            .organization_key(&OrganizationId::new("org-b").unwrap())
            .unwrap();
        assert_eq!(*a, *again);
        assert_ne!(*a, *b);
    }

    #[test]
    fn identity_seal_key_is_stable_and_independent_from_organization_keys() {
        let provider = MasterKeyProvider::from_master_key(Zeroizing::new([0x31; KEY_LEN]));
        let seal = provider.identity_seal_key().unwrap();
        assert_eq!(*seal, *provider.identity_seal_key().unwrap());
        let other = MasterKeyProvider::from_master_key(Zeroizing::new([0x32; KEY_LEN]));
        assert_ne!(*seal, *other.identity_seal_key().unwrap());
        assert_ne!(
            *seal,
            *provider
                .organization_key(&OrganizationId::new("org-a").unwrap())
                .unwrap()
        );
    }

    #[test]
    fn client_tls_identity_rejects_non_pem_and_oversized_material() {
        assert!(
            ClientTlsIdentity::from_pem(
                b"not a certificate".to_vec(),
                Zeroizing::new(b"not a key".to_vec()),
            )
            .is_err()
        );
        assert!(
            ClientTlsIdentity::from_pem(
                b"-----BEGIN CERTIFICATE-----\nsynthetic\n-----END CERTIFICATE-----".to_vec(),
                Zeroizing::new(
                    b"-----BEGIN PRIVATE KEY-----\nsynthetic\n-----END PRIVATE KEY-----".to_vec(),
                ),
            )
            .is_ok()
        );
        assert!(
            ClientTlsIdentity::from_pem(
                b"-----BEGIN CERTIFICATE-----\nsynthetic\n-----END CERTIFICATE-----".to_vec(),
                Zeroizing::new(vec![b'X'; MAX_PEM_BYTES + 1]),
            )
            .is_err()
        );
    }

    #[test]
    fn systemd_identity_loader_rejects_group_or_world_readable_private_keys() {
        let dir = tempfile::tempdir().unwrap();
        fs::write(
            dir.path().join("tarantula-agent-client-cert.pem"),
            b"-----BEGIN CERTIFICATE-----\nsynthetic\n-----END CERTIFICATE-----",
        )
        .unwrap();
        let key_path = dir.path().join("tarantula-agent-client-key.pem");
        fs::write(
            &key_path,
            b"-----BEGIN PRIVATE KEY-----\nsynthetic\n-----END PRIVATE KEY-----",
        )
        .unwrap();
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            fs::set_permissions(&key_path, fs::Permissions::from_mode(0o400)).unwrap();
        }
        assert!(from_client_credential_files(dir.path()).is_ok());
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            fs::set_permissions(&key_path, fs::Permissions::from_mode(0o444)).unwrap();
            assert!(matches!(
                from_client_credential_files(dir.path()),
                Err(KeyProviderError::InvalidIdentity)
            ));
        }
    }

    #[test]
    fn credential_file_requires_exact_master_key_length() {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("credential");
        fs::write(&path, [0x44; KEY_LEN]).unwrap();
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            fs::set_permissions(&path, fs::Permissions::from_mode(0o400)).unwrap();
        }
        let provider = from_credential_file(&path).unwrap();
        let actual = provider
            .organization_key(&OrganizationId::new("org-a").unwrap())
            .unwrap();
        let expected = MasterKeyProvider::from_master_key(Zeroizing::new([0x44; KEY_LEN]))
            .organization_key(&OrganizationId::new("org-a").unwrap())
            .unwrap();
        assert_eq!(*actual, *expected);

        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            fs::set_permissions(&path, fs::Permissions::from_mode(0o600)).unwrap();
        }
        fs::write(&path, [0x44; KEY_LEN - 1]).unwrap();
        assert!(matches!(
            from_credential_file(&path),
            Err(KeyProviderError::InvalidKey)
        ));
    }

    #[cfg(windows)]
    #[test]
    fn dpapi_round_trip_protects_and_recovers_master_key() {
        let original = [0x52; KEY_LEN];
        let ciphertext = windows_dpapi::protect_master_key(&original).unwrap();
        assert_ne!(ciphertext.as_slice(), original.as_slice());
        let provider = windows_dpapi::load_master_key(&ciphertext).unwrap();
        let key = provider
            .organization_key(&OrganizationId::new("org-a").unwrap())
            .unwrap();
        let expected = MasterKeyProvider::from_master_key(Zeroizing::new(original))
            .organization_key(&OrganizationId::new("org-a").unwrap())
            .unwrap();
        assert_eq!(*key, *expected);
    }

    #[cfg(windows)]
    #[test]
    fn dpapi_round_trip_protects_client_tls_private_key() {
        let identity = ClientTlsIdentity::from_pem(
            b"-----BEGIN CERTIFICATE-----\nsynthetic\n-----END CERTIFICATE-----".to_vec(),
            Zeroizing::new(
                b"-----BEGIN PRIVATE KEY-----\nsynthetic\n-----END PRIVATE KEY-----".to_vec(),
            ),
        )
        .unwrap();
        let ciphertext = windows_dpapi::protect_client_tls_identity(&identity).unwrap();
        assert!(
            !ciphertext
                .windows(b"synthetic".len())
                .any(|part| part == b"synthetic")
        );
        let recovered = windows_dpapi::load_client_tls_identity(&ciphertext).unwrap();
        assert_eq!(recovered.certificate_pem, identity.certificate_pem);
        assert_eq!(
            recovered.private_key_pem.as_slice(),
            identity.private_key_pem.as_slice()
        );
    }
}
