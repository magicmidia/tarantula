//! Identidade TLS do AGENT em repouso (02-T10).
//!
//! A chave privada P-256 e gerada no AGENT, selada com AES-256-GCM sob uma chave
//! derivada do segredo mestre da instancia (DPAPI no Windows, credencial systemd
//! no Linux; ver `key_provider`) e nunca sai do host nem aparece em claro em
//! disco, log ou argv. Estados e quedas:
//!
//! * `identity.pending`: chave gerada, certificado ainda nao instalado. Repetir
//!   `begin_enrollment` apos queda reaproveita a mesma chave (nao ha chave nova
//!   por tentativa); o SERVER ve sempre a mesma chave publica.
//! * `identity.installed`: chave + cadeia emitida. So nasce se o certificado
//!   assina a chave publica pendente; a pendente e removida depois.
//!
//! * `identity.renewing` (02-T12): a renovacao do certificado. Primeiro so a chave NOVA (o CSR sai
//!   dela e o pedido pode ser repetido com a mesma chave); depois, tambem a cadeia recebida. A
//!   identidade instalada (chave e folha antigas) NAO e tocada ate a nova abrir uma sessao: so entao
//!   `promote_renewed` a substitui, atomicamente (arquivo temporario + `rename` por cima), e a
//!   renovacao e removida. Queda entre as duas etapas e recuperada na abertura.
//!
//! Escritas usam arquivo temporario + `hard_link` (nao substitui nada existente,
//! atomico em NTFS e POSIX); leituras recusam symlink, tipo inesperado, excesso
//! de tamanho, permissao de grupo/outros (Unix) e troca do arquivo entre a
//! verificacao e a abertura. Um unico processo AGENT e dono do diretorio.
//! Limite: ACLs de diretorio no Windows pertencem ao instalador (OND-07); o
//! conteudo continua selado.

use std::{
    fmt,
    fs::{self, File, OpenOptions},
    io::{Read, Write},
    path::{Path, PathBuf},
};

use ring::{
    aead::{AES_256_GCM, Aad, LessSafeKey, Nonce, UnboundKey},
    digest::{SHA256, digest},
    rand::{SecureRandom, SystemRandom},
    signature::{ECDSA_P256_SHA256_ASN1, UnparsedPublicKey},
};
use x509_parser::{
    asn1_rs::FromDer, certificate::X509Certificate, extensions::GeneralName,
    parse_x509_certificate, pem::Pem,
};
use zeroize::Zeroizing;

use crate::{
    csr::{self, CsrError},
    key_provider::{ClientTlsIdentity, KeyProviderError, MasterKeyProvider},
};

const MAGIC: &[u8; 4] = b"TAI1";
const KIND_PENDING: u8 = 1;
const KIND_INSTALLED: u8 = 2;
const NONCE_LEN: usize = 12;
const TAG_LEN: usize = 16;
const MAX_SEALED_BYTES: u64 = 128 * 1024;
const MAX_CHAIN_PEM_BYTES: usize = 64 * 1024;
const MAX_CHAIN_CERTIFICATES: usize = 8;
const KIND_RENEWING: u8 = 3;
const KIND_RENEWED: u8 = 4;
const PENDING_FILE: &str = "identity.pending";
const RENEWING_FILE: &str = "identity.renewing";
const INSTALLED_FILE: &str = "identity.installed";
#[cfg(windows)]
const MASTER_KEY_FILE: &str = "master-key.dpapi";

#[derive(Debug)]
pub enum IdentityError {
    /// Diretorio/arquivo e symlink, tem tipo inesperado ou foi trocado durante a leitura.
    InsecurePath,
    /// Arquivo ou diretorio acessivel a grupo/outros (Unix).
    InsecurePermissions,
    /// Nenhuma chave/identidade no estado esperado.
    Missing,
    /// Corrompido, adulterado, de outra instancia/slot ou selado com outro segredo mestre.
    Unreadable,
    AlreadyEnrolled,
    NotPending,
    /// Ja ha um certificado de renovacao recebido, esperando ser aceito numa sessao.
    RenewalPending,
    InvalidCertificate,
    /// O certificado nao certifica a chave privada guardada.
    CertificateKeyMismatch,
    Io,
    Csr(CsrError),
    Key(KeyProviderError),
}

impl fmt::Display for IdentityError {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        formatter.write_str(match self {
            Self::InsecurePath => "identity path is not a plain private file or directory",
            Self::InsecurePermissions => "identity files must not be accessible to group or others",
            Self::Missing => "identity material is missing",
            Self::Unreadable => {
                "identity material is corrupt, tampered or bound to another instance"
            }
            Self::AlreadyEnrolled => "an identity is already installed",
            Self::NotPending => "no enrollment key is pending",
            Self::RenewalPending => "a renewed certificate is already waiting to be accepted",
            Self::InvalidCertificate => "invalid certificate chain",
            Self::CertificateKeyMismatch => "certificate does not match the stored private key",
            Self::Io => "identity storage I/O failed",
            Self::Csr(_) => "CSR generation failed",
            Self::Key(_) => "master key provider failed",
        })
    }
}

impl std::error::Error for IdentityError {}

impl From<CsrError> for IdentityError {
    fn from(error: CsrError) -> Self {
        Self::Csr(error)
    }
}

impl From<KeyProviderError> for IdentityError {
    fn from(error: KeyProviderError) -> Self {
        Self::Key(error)
    }
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum IdentityState {
    NotEnrolled,
    PendingCertificate,
    Installed,
}

/// Etapa da renovacao do certificado (`identity.renewing`).
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum RenewalState {
    None,
    /// Chave nova gerada e CSR possivel; o certificado ainda nao chegou.
    KeyPending,
    /// Cadeia recebida, ainda nao provada numa sessao: a identidade instalada segue valendo.
    CertificateReceived,
}

enum Renewing {
    Key(Zeroizing<Vec<u8>>),
    Received {
        chain_pem: Vec<u8>,
        pkcs8: Zeroizing<Vec<u8>>,
    },
}

/// Pedido a enviar ao SERVER (publico; sem segredo).
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct CertificateRequest {
    pub der: Vec<u8>,
    pub pem: String,
}

/// Dados publicos do certificado instalado (seguros para log e diagnostico).
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct InstalledIdentity {
    pub not_after_unix: i64,
    pub leaf_sha256: [u8; 32],
}

pub struct IdentityStore {
    dir: PathBuf,
    instance_id: [u8; 16],
    seal_key: Zeroizing<[u8; 32]>,
}

impl IdentityStore {
    /// Abre (criando com modo 0700 no Unix) o diretorio de identidade da instancia.
    pub fn open(
        dir: &Path,
        instance_id: [u8; 16],
        master: &MasterKeyProvider,
    ) -> Result<Self, IdentityError> {
        if instance_id == [0; 16] {
            return Err(IdentityError::Unreadable);
        }
        ensure_private_dir(dir)?;
        let store = Self {
            dir: dir.to_path_buf(),
            instance_id,
            seal_key: master.identity_seal_key()?,
        };
        store.remove_stale_temporaries()?;
        store.finish_interrupted_install()?;
        store.finish_interrupted_promotion()?;
        Ok(store)
    }

    pub fn state(&self) -> Result<IdentityState, IdentityError> {
        if exists(&self.dir.join(INSTALLED_FILE))? {
            Ok(IdentityState::Installed)
        } else if exists(&self.dir.join(PENDING_FILE))? {
            Ok(IdentityState::PendingCertificate)
        } else {
            Ok(IdentityState::NotEnrolled)
        }
    }

    /// Gera (ou retoma) a chave de inscricao e devolve o CSR assinado por ela.
    /// Chave pendente corrompida nao e substituida em silencio: falha fechada.
    pub fn begin_enrollment(&self, common_name: &str) -> Result<CertificateRequest, IdentityError> {
        if exists(&self.dir.join(INSTALLED_FILE))? {
            return Err(IdentityError::AlreadyEnrolled);
        }
        let pkcs8 = match self.read_pending()? {
            Some(existing) => existing,
            None => {
                let fresh = csr::generate_pkcs8()?;
                let sealed = self.seal(KIND_PENDING, &fresh)?;
                match write_new(&self.dir, PENDING_FILE, &sealed)? {
                    Written::Created => fresh,
                    // Outro escritor venceu a corrida: usa a chave que ficou.
                    Written::AlreadyExists => self.read_pending()?.ok_or(IdentityError::Missing)?,
                }
            }
        };
        let der = csr::build_csr_der(&pkcs8, common_name)?;
        let pem = String::from_utf8(csr::pem_encode("CERTIFICATE REQUEST", &der).to_vec())
            .map_err(|_| IdentityError::Io)?;
        Ok(CertificateRequest { der, pem })
    }

    /// Instala a cadeia emitida (folha primeiro) se a folha certifica a chave
    /// pendente. Repetir com a mesma folha depois de instalada e idempotente.
    pub fn install_certificate(
        &self,
        chain_pem: &[u8],
    ) -> Result<InstalledIdentity, IdentityError> {
        let chain = parse_chain(chain_pem, None, None)?;
        if let Some(installed) = self.read_installed()? {
            let (stored_chain, _) = split_installed(&installed)?;
            return if parse_chain(stored_chain, None, None)?.leaf_der == chain.leaf_der {
                Ok(chain.info())
            } else {
                Err(IdentityError::AlreadyEnrolled)
            };
        }
        let pkcs8 = self.read_pending()?.ok_or(IdentityError::NotPending)?;
        if !leaf_certifies(&chain.leaf_der, &pkcs8)? {
            return Err(IdentityError::CertificateKeyMismatch);
        }
        let mut plaintext = Zeroizing::new(Vec::with_capacity(4 + chain_pem.len() + pkcs8.len()));
        plaintext.extend_from_slice(&(chain_pem.len() as u32).to_be_bytes());
        plaintext.extend_from_slice(chain_pem);
        plaintext.extend_from_slice(&pkcs8);
        let sealed = self.seal(KIND_INSTALLED, &plaintext)?;
        match write_new(&self.dir, INSTALLED_FILE, &sealed)? {
            Written::Created => {}
            Written::AlreadyExists => return self.install_certificate(chain_pem),
        }
        remove_if_exists(&self.dir.join(PENDING_FILE))?;
        sync_dir(&self.dir)?;
        Ok(chain.info())
    }

    /// Reconstroi a identidade mTLS (chave so em memoria `Zeroizing`).
    pub fn load(&self) -> Result<ClientTlsIdentity, IdentityError> {
        let installed = self.read_installed()?.ok_or(IdentityError::Missing)?;
        let (chain_pem, pkcs8) = split_installed(&installed)?;
        let key_pem = csr::pem_encode("PRIVATE KEY", pkcs8);
        ClientTlsIdentity::from_pem(chain_pem.to_vec(), key_pem).map_err(IdentityError::from)
    }

    /// Descarta a chave pendente (acao explicita do operador; a inscricao
    /// consumida no SERVER precisara de novo grant).
    pub fn discard_pending(&self) -> Result<(), IdentityError> {
        if exists(&self.dir.join(INSTALLED_FILE))? {
            return Err(IdentityError::AlreadyEnrolled);
        }
        remove_if_exists(&self.dir.join(PENDING_FILE))
    }

    /// Dados publicos do certificado INSTALADO (o que esta em uso).
    pub fn installed_info(&self) -> Result<InstalledIdentity, IdentityError> {
        let installed = self.read_installed()?.ok_or(IdentityError::Missing)?;
        let (chain_pem, _) = split_installed(&installed)?;
        Ok(parse_chain(chain_pem, None, None)?.info())
    }

    pub fn renewal_state(&self) -> Result<RenewalState, IdentityError> {
        Ok(match self.read_renewing()? {
            None => RenewalState::None,
            Some(Renewing::Key(_)) => RenewalState::KeyPending,
            Some(Renewing::Received { .. }) => RenewalState::CertificateReceived,
        })
    }

    /// Chave NOVA (nunca a instalada) e o CSR dela. Repetir apos queda reaproveita a mesma chave; so
    /// existe com identidade instalada e sem certificado de renovacao ja recebido.
    pub fn begin_renewal(&self, common_name: &str) -> Result<CertificateRequest, IdentityError> {
        if !exists(&self.dir.join(INSTALLED_FILE))? {
            return Err(IdentityError::Missing);
        }
        let pkcs8 = match self.read_renewing()? {
            Some(Renewing::Key(existing)) => existing,
            Some(Renewing::Received { .. }) => return Err(IdentityError::RenewalPending),
            None => {
                let fresh = csr::generate_pkcs8()?;
                let sealed = self.seal(KIND_RENEWING, &fresh)?;
                match write_new(&self.dir, RENEWING_FILE, &sealed)? {
                    Written::Created => fresh,
                    Written::AlreadyExists => match self.read_renewing()? {
                        Some(Renewing::Key(existing)) => existing,
                        _ => return Err(IdentityError::RenewalPending),
                    },
                }
            }
        };
        let der = csr::build_csr_der(&pkcs8, common_name)?;
        let pem = String::from_utf8(csr::pem_encode("CERTIFICATE REQUEST", &der).to_vec())
            .map_err(|_| IdentityError::Io)?;
        Ok(CertificateRequest { der, pem })
    }

    /// Guarda a cadeia da renovacao se a folha certifica a chave nova (e e outra folha). Nao troca
    /// nada em uso. Repetir com a mesma folha e idempotente.
    pub fn store_renewed_certificate(
        &self,
        chain_pem: &[u8],
    ) -> Result<InstalledIdentity, IdentityError> {
        let chain = parse_chain(chain_pem, None, None)?;
        let pkcs8 = match self.read_renewing()? {
            Some(Renewing::Key(pkcs8)) => pkcs8,
            Some(Renewing::Received {
                chain_pem: stored, ..
            }) => {
                return if parse_chain(&stored, None, None)?.leaf_der == chain.leaf_der {
                    Ok(chain.info())
                } else {
                    Err(IdentityError::RenewalPending)
                };
            }
            None => return Err(IdentityError::NotPending),
        };
        if !leaf_certifies(&chain.leaf_der, &pkcs8)? {
            return Err(IdentityError::CertificateKeyMismatch);
        }
        let installed = self.read_installed()?.ok_or(IdentityError::Missing)?;
        let (installed_chain, _) = split_installed(&installed)?;
        if parse_chain(installed_chain, None, None)?.leaf_der == chain.leaf_der {
            return Err(IdentityError::InvalidCertificate);
        }
        let sealed = self.seal(KIND_RENEWED, &bundle(chain_pem, &pkcs8))?;
        write_replace(&self.dir, RENEWING_FILE, &sealed)?;
        Ok(chain.info())
    }

    /// A identidade da renovacao (chave nova + cadeia recebida), para tentar uma sessao com ela.
    pub fn load_renewed(&self) -> Result<Option<ClientTlsIdentity>, IdentityError> {
        match self.read_renewing()? {
            Some(Renewing::Received { chain_pem, pkcs8 }) => {
                let key_pem = csr::pem_encode("PRIVATE KEY", &pkcs8);
                Ok(Some(
                    ClientTlsIdentity::from_pem(chain_pem, key_pem).map_err(IdentityError::from)?,
                ))
            }
            _ => Ok(None),
        }
    }

    /// A nova identidade foi aceita numa sessao: ela passa a ser a instalada (substituicao atomica
    /// por `rename`; a antiga so some nesse instante) e a renovacao e removida.
    pub fn promote_renewed(&self) -> Result<InstalledIdentity, IdentityError> {
        let Some(Renewing::Received { chain_pem, pkcs8 }) = self.read_renewing()? else {
            return Err(IdentityError::NotPending);
        };
        let info = parse_chain(&chain_pem, None, None)?.info();
        let sealed = self.seal(KIND_INSTALLED, &bundle(&chain_pem, &pkcs8))?;
        write_replace(&self.dir, INSTALLED_FILE, &sealed)?;
        remove_if_exists(&self.dir.join(RENEWING_FILE))?;
        sync_dir(&self.dir)?;
        Ok(info)
    }

    /// Abandona a renovacao em curso (a identidade instalada nao muda).
    pub fn discard_renewal(&self) -> Result<(), IdentityError> {
        remove_if_exists(&self.dir.join(RENEWING_FILE))?;
        sync_dir(&self.dir)
    }

    fn read_renewing(&self) -> Result<Option<Renewing>, IdentityError> {
        let Some(bytes) = read_regular(&self.dir.join(RENEWING_FILE))? else {
            return Ok(None);
        };
        match bytes.get(MAGIC.len()) {
            Some(&KIND_RENEWING) => {
                let pkcs8 = self.unseal(KIND_RENEWING, &bytes)?;
                csr::public_key(&pkcs8).map_err(|_| IdentityError::Unreadable)?;
                Ok(Some(Renewing::Key(pkcs8)))
            }
            Some(&KIND_RENEWED) => {
                let plaintext = self.unseal(KIND_RENEWED, &bytes)?;
                let (chain_pem, pkcs8) = split_installed(&plaintext)?;
                csr::public_key(pkcs8).map_err(|_| IdentityError::Unreadable)?;
                Ok(Some(Renewing::Received {
                    chain_pem: chain_pem.to_vec(),
                    pkcs8: Zeroizing::new(pkcs8.to_vec()),
                }))
            }
            _ => Err(IdentityError::Unreadable),
        }
    }

    /// Queda entre trocar a instalada e remover a renovacao: se a instalada JA e a da renovacao, a
    /// renovacao e resto e sai; qualquer outro caso fica como esta.
    fn finish_interrupted_promotion(&self) -> Result<(), IdentityError> {
        // Renovacao ilegivel nao impede o AGENT de abrir com a identidade instalada.
        let Some(Renewing::Received { chain_pem, .. }) = self.read_renewing().ok().flatten() else {
            return Ok(());
        };
        let installed = self.read_installed()?.ok_or(IdentityError::Missing)?;
        let (installed_chain, _) = split_installed(&installed)?;
        if parse_chain(installed_chain, None, None)?.leaf_der
            == parse_chain(&chain_pem, None, None)?.leaf_der
        {
            remove_if_exists(&self.dir.join(RENEWING_FILE))?;
            sync_dir(&self.dir)?;
        }
        Ok(())
    }

    fn read_pending(&self) -> Result<Option<Zeroizing<Vec<u8>>>, IdentityError> {
        match read_regular(&self.dir.join(PENDING_FILE))? {
            None => Ok(None),
            Some(bytes) => {
                let pkcs8 = self.unseal(KIND_PENDING, &bytes)?;
                csr::public_key(&pkcs8).map_err(|_| IdentityError::Unreadable)?;
                Ok(Some(pkcs8))
            }
        }
    }

    fn read_installed(&self) -> Result<Option<Zeroizing<Vec<u8>>>, IdentityError> {
        match read_regular(&self.dir.join(INSTALLED_FILE))? {
            None => Ok(None),
            Some(bytes) => Ok(Some(self.unseal(KIND_INSTALLED, &bytes)?)),
        }
    }

    /// Queda entre instalar e remover a pendente: a instalada vence, mas so
    /// descartamos a pendente depois de provar que a instalada abre e confere.
    fn finish_interrupted_install(&self) -> Result<(), IdentityError> {
        if exists(&self.dir.join(INSTALLED_FILE))? && exists(&self.dir.join(PENDING_FILE))? {
            self.load()?;
            remove_if_exists(&self.dir.join(PENDING_FILE))?;
            sync_dir(&self.dir)?;
        }
        Ok(())
    }

    fn remove_stale_temporaries(&self) -> Result<(), IdentityError> {
        for entry in fs::read_dir(&self.dir).map_err(|_| IdentityError::Io)? {
            let entry = entry.map_err(|_| IdentityError::Io)?;
            let name = entry.file_name();
            let name = name.to_string_lossy();
            if name.starts_with(".identity.") && name.ends_with(".tmp") {
                let metadata = fs::symlink_metadata(entry.path()).map_err(|_| IdentityError::Io)?;
                if metadata.is_file() {
                    fs::remove_file(entry.path()).map_err(|_| IdentityError::Io)?;
                }
            }
        }
        Ok(())
    }

    fn aad(&self, kind: u8) -> Vec<u8> {
        let mut aad = b"tarantula-agent/identity/v1".to_vec();
        aad.push(kind);
        aad.extend_from_slice(&self.instance_id);
        aad
    }

    fn seal(&self, kind: u8, plaintext: &[u8]) -> Result<Vec<u8>, IdentityError> {
        let key = LessSafeKey::new(
            UnboundKey::new(&AES_256_GCM, &self.seal_key[..]).map_err(|_| IdentityError::Io)?,
        );
        let mut nonce = [0_u8; NONCE_LEN];
        SystemRandom::new()
            .fill(&mut nonce)
            .map_err(|_| IdentityError::Io)?;
        let mut body = plaintext.to_vec();
        let sealed = key.seal_in_place_append_tag(
            Nonce::assume_unique_for_key(nonce),
            Aad::from(self.aad(kind)),
            &mut body,
        );
        let result = sealed.map(|()| {
            let mut out = Vec::with_capacity(MAGIC.len() + 1 + NONCE_LEN + body.len());
            out.extend_from_slice(MAGIC);
            out.push(kind);
            out.extend_from_slice(&nonce);
            out.extend_from_slice(&body);
            out
        });
        zeroize::Zeroize::zeroize(&mut body);
        result.map_err(|_| IdentityError::Io)
    }

    fn unseal(&self, kind: u8, bytes: &[u8]) -> Result<Zeroizing<Vec<u8>>, IdentityError> {
        let header = MAGIC.len() + 1 + NONCE_LEN;
        if bytes.len() < header + TAG_LEN
            || &bytes[..MAGIC.len()] != MAGIC
            || bytes[MAGIC.len()] != kind
        {
            return Err(IdentityError::Unreadable);
        }
        let nonce: [u8; NONCE_LEN] = bytes[MAGIC.len() + 1..header]
            .try_into()
            .map_err(|_| IdentityError::Unreadable)?;
        let key = LessSafeKey::new(
            UnboundKey::new(&AES_256_GCM, &self.seal_key[..]).map_err(|_| IdentityError::Io)?,
        );
        let mut body = Zeroizing::new(bytes[header..].to_vec());
        let length = key
            .open_in_place(
                Nonce::assume_unique_for_key(nonce),
                Aad::from(self.aad(kind)),
                &mut body,
            )
            .map_err(|_| IdentityError::Unreadable)?
            .len();
        body.truncate(length);
        Ok(body)
    }
}

struct Chain {
    leaf_der: Vec<u8>,
    not_after_unix: i64,
}

impl Chain {
    fn info(&self) -> InstalledIdentity {
        InstalledIdentity {
            not_after_unix: self.not_after_unix,
            leaf_sha256: digest(&SHA256, &self.leaf_der)
                .as_ref()
                .try_into()
                .unwrap_or([0; 32]),
        }
    }
}

/// Valida a cadeia SEM instalar nada (02-T10, B4): ver `parse_chain`. Serve ao
/// `enroll`, que confere a resposta do SERVER antes de qualquer escrita.
pub fn validate_chain(
    chain_pem: &[u8],
    expected_root_der: Option<&[u8]>,
) -> Result<InstalledIdentity, IdentityError> {
    parse_chain(chain_pem, expected_root_der, None).map(|chain| chain.info())
}

/// Validacao da resposta do `enroll` (PKI-AGENT §2/§4): alem de `validate_chain`, a
/// cadeia tem de trazer a folha E ao menos a intermediaria (folha sozinha e recusada) e a
/// folha tem de nomear ESTE AGENT: `CN=agent:<uuid>` e o unico SAN
/// `URI:urn:tarantula:agent:<uuid>`, com o uuid (8-4-4-4-12) do `agent_instance_id`.
pub fn validate_enrollment_chain(
    chain_pem: &[u8],
    agent_instance_id: &[u8; 16],
) -> Result<InstalledIdentity, IdentityError> {
    parse_chain(chain_pem, None, Some(agent_instance_id)).map(|chain| chain.info())
}

fn agent_uuid(id: &[u8; 16]) -> String {
    let hex: String = id.iter().map(|byte| format!("{byte:02x}")).collect();
    format!(
        "{}-{}-{}-{}-{}",
        &hex[0..8],
        &hex[8..12],
        &hex[12..16],
        &hex[16..20],
        &hex[20..32]
    )
}

/// Assunto = exatamente um atributo, `CN=agent:<uuid>`; SAN = exatamente
/// `URI:urn:tarantula:agent:<uuid>`.
fn names_agent(certificate: &X509Certificate<'_>, id: &[u8; 16]) -> bool {
    let uuid = agent_uuid(id);
    let subject = certificate.subject();
    let common_name_ok = subject.iter_attributes().count() == 1
        && matches!(
            subject.iter_common_name().next().map(|cn| cn.as_str()),
            Some(Ok(name)) if name == format!("agent:{uuid}")
        );
    let uri = format!("urn:tarantula:agent:{uuid}");
    let san_ok = matches!(
        certificate.subject_alternative_name(),
        Ok(Some(san)) if matches!(
            san.value.general_names.as_slice(),
            [GeneralName::URI(found)] if *found == uri
        )
    );
    common_name_ok && san_ok
}

/// OID ecdsa-with-SHA256: unico algoritmo de assinatura aceito na v1 (PKI-AGENT §2).
const OID_ECDSA_SHA256: &str = "1.2.840.10045.4.3.2";

/// `certificate` foi assinado pela chave de `issuer` (ECDSA P-256 + SHA-256; o
/// algoritmo do TBS e o externo coincidem).
fn signed_by(certificate: &X509Certificate<'_>, issuer: &X509Certificate<'_>) -> bool {
    let outer = &certificate.signature_algorithm.algorithm;
    outer.to_id_string() == OID_ECDSA_SHA256
        && certificate.tbs_certificate.signature.algorithm == *outer
        && UnparsedPublicKey::new(
            &ECDSA_P256_SHA256_ASN1,
            issuer.public_key().subject_public_key.data.as_ref(),
        )
        .verify(
            certificate.tbs_certificate.as_ref(),
            certificate.signature_value.data.as_ref(),
        )
        .is_ok()
}

/// `certificate` pode emitir outros: CA, `keyCertSign` se declarado e `pathlen`
/// compativel com `below` CAs intermediarias abaixo dele.
fn may_issue(certificate: &X509Certificate<'_>, below: usize) -> bool {
    let Ok(Some(constraints)) = certificate.basic_constraints() else {
        return false;
    };
    if !constraints.value.ca
        || constraints
            .value
            .path_len_constraint
            .is_some_and(|limit| below > limit as usize)
    {
        return false;
    }
    match certificate.key_usage() {
        Ok(None) => true,
        Ok(Some(usage)) => usage.value.key_cert_sign(),
        Err(_) => false,
    }
}

/// Folha de AGENT: nao-CA, `clientAuth` explicito e, se houver `keyUsage`,
/// `digitalSignature`.
fn is_client_leaf(certificate: &X509Certificate<'_>) -> bool {
    if certificate.basic_constraints().is_err()
        || certificate.is_ca()
        || !matches!(certificate.extended_key_usage(), Ok(Some(eku)) if eku.value.client_auth)
    {
        return false;
    }
    match certificate.key_usage() {
        Ok(None) => true,
        Ok(Some(usage)) => usage.value.digital_signature(),
        Err(_) => false,
    }
}

/// Valida a cadeia (1..=8 blocos CERTIFICATE bem formados, folha primeiro):
/// folha nao-CA com `clientAuth`; cada certificado assinado pelo seguinte, cujo
/// assunto e o emissor do anterior e que pode emitir (CA, `keyCertSign`,
/// `pathlen`); um ultimo certificado autoassinado assina a si mesmo. Com
/// `expected_root_der` a cadeia tem de terminar nessa raiz (ela propria ou
/// assinada por ela); sem ele o ultimo elo nao e ancorado (o SERVER recusa no
/// handshake). So ECDSA P-256 + SHA-256. Nao avalia validade temporal: o relogio
/// local nao e prova de tempo (DEC-036); a renovacao usa `not_after_unix`.
fn parse_chain(
    chain_pem: &[u8],
    expected_root_der: Option<&[u8]>,
    enrolling: Option<&[u8; 16]>,
) -> Result<Chain, IdentityError> {
    if chain_pem.is_empty() || chain_pem.len() > MAX_CHAIN_PEM_BYTES {
        return Err(IdentityError::InvalidCertificate);
    }
    let mut blocks = Vec::new();
    for block in Pem::iter_from_buffer(chain_pem) {
        let block = block.map_err(|_| IdentityError::InvalidCertificate)?;
        if block.label != "CERTIFICATE" || blocks.len() == MAX_CHAIN_CERTIFICATES {
            return Err(IdentityError::InvalidCertificate);
        }
        blocks.push(block.contents);
    }
    let certificates = blocks
        .iter()
        .map(|der| match parse_x509_certificate(der) {
            Ok(([], certificate)) => Ok(certificate),
            _ => Err(IdentityError::InvalidCertificate),
        })
        .collect::<Result<Vec<_>, _>>()?;
    let (Some(leaf), Some(last)) = (certificates.first(), certificates.last()) else {
        return Err(IdentityError::InvalidCertificate);
    };
    if !is_client_leaf(leaf) {
        return Err(IdentityError::InvalidCertificate);
    }
    if let Some(id) = enrolling
        && (certificates.len() < 2 || !names_agent(leaf, id))
    {
        return Err(IdentityError::InvalidCertificate);
    }
    for (index, pair) in certificates.windows(2).enumerate() {
        let (certificate, issuer) = (&pair[0], &pair[1]);
        if certificate.issuer().as_raw() != issuer.subject().as_raw()
            || !signed_by(certificate, issuer)
            || !may_issue(issuer, index)
        {
            return Err(IdentityError::InvalidCertificate);
        }
    }
    let self_signed = last.issuer().as_raw() == last.subject().as_raw();
    if self_signed && !signed_by(last, last) {
        return Err(IdentityError::InvalidCertificate);
    }
    if let Some(root_der) = expected_root_der {
        let (rest, root) =
            parse_x509_certificate(root_der).map_err(|_| IdentityError::InvalidCertificate)?;
        let ends_at_root = if last.as_raw() == root_der {
            true
        } else {
            rest.is_empty()
                && !self_signed
                && last.issuer().as_raw() == root.subject().as_raw()
                && signed_by(last, &root)
                && may_issue(&root, certificates.len() - 1)
        };
        if !ends_at_root {
            return Err(IdentityError::InvalidCertificate);
        }
    }
    Ok(Chain {
        not_after_unix: leaf.validity().not_after.timestamp(),
        leaf_der: blocks[0].clone(),
    })
}

fn leaf_certifies(leaf_der: &[u8], pkcs8: &[u8]) -> Result<bool, IdentityError> {
    let (_, certificate): (_, X509Certificate<'_>) =
        X509Certificate::from_der(leaf_der).map_err(|_| IdentityError::InvalidCertificate)?;
    let public = csr::public_key(pkcs8).map_err(|_| IdentityError::Unreadable)?;
    Ok(certificate.public_key().subject_public_key.data.as_ref() == public.as_slice())
}

fn bundle(chain_pem: &[u8], pkcs8: &[u8]) -> Zeroizing<Vec<u8>> {
    let mut plaintext = Zeroizing::new(Vec::with_capacity(4 + chain_pem.len() + pkcs8.len()));
    plaintext.extend_from_slice(&(chain_pem.len() as u32).to_be_bytes());
    plaintext.extend_from_slice(chain_pem);
    plaintext.extend_from_slice(pkcs8);
    plaintext
}

fn split_installed(plaintext: &[u8]) -> Result<(&[u8], &[u8]), IdentityError> {
    let length = plaintext
        .get(..4)
        .and_then(|prefix| <[u8; 4]>::try_from(prefix).ok())
        .map(|prefix| u32::from_be_bytes(prefix) as usize)
        .ok_or(IdentityError::Unreadable)?;
    let end = 4_usize
        .checked_add(length)
        .ok_or(IdentityError::Unreadable)?;
    if length == 0 || end >= plaintext.len() {
        return Err(IdentityError::Unreadable);
    }
    Ok((&plaintext[4..end], &plaintext[end..]))
}

// ---- sistema de arquivos -------------------------------------------------

enum Written {
    Created,
    AlreadyExists,
}

fn exists(path: &Path) -> Result<bool, IdentityError> {
    match fs::symlink_metadata(path) {
        Ok(_) => Ok(true),
        Err(error) if error.kind() == std::io::ErrorKind::NotFound => Ok(false),
        Err(_) => Err(IdentityError::Io),
    }
}

fn ensure_private_dir(dir: &Path) -> Result<(), IdentityError> {
    if !exists(dir)? {
        let mut builder = fs::DirBuilder::new();
        builder.recursive(true);
        #[cfg(unix)]
        std::os::unix::fs::DirBuilderExt::mode(&mut builder, 0o700);
        builder.create(dir).map_err(|_| IdentityError::Io)?;
    }
    let metadata = fs::symlink_metadata(dir).map_err(|_| IdentityError::Io)?;
    if metadata.file_type().is_symlink() || !metadata.is_dir() {
        return Err(IdentityError::InsecurePath);
    }
    #[cfg(unix)]
    if std::os::unix::fs::PermissionsExt::mode(&metadata.permissions()) & 0o077 != 0 {
        return Err(IdentityError::InsecurePermissions);
    }
    Ok(())
}

/// Le um arquivo regular selado; `None` se nao existir.
fn read_regular(path: &Path) -> Result<Option<Vec<u8>>, IdentityError> {
    let before = match fs::symlink_metadata(path) {
        Ok(metadata) => metadata,
        Err(error) if error.kind() == std::io::ErrorKind::NotFound => return Ok(None),
        Err(_) => return Err(IdentityError::Io),
    };
    if before.file_type().is_symlink() || !before.is_file() {
        return Err(IdentityError::InsecurePath);
    }
    if before.len() > MAX_SEALED_BYTES {
        return Err(IdentityError::Unreadable);
    }
    #[cfg(unix)]
    if std::os::unix::fs::PermissionsExt::mode(&before.permissions()) & 0o077 != 0 {
        return Err(IdentityError::InsecurePermissions);
    }
    let mut file = open_without_following(path)?;
    let opened = file.metadata().map_err(|_| IdentityError::Io)?;
    #[cfg(unix)]
    {
        use std::os::unix::fs::MetadataExt;
        if opened.dev() != before.dev() || opened.ino() != before.ino() {
            return Err(IdentityError::InsecurePath);
        }
    }
    if opened.file_type().is_symlink() || !opened.is_file() || opened.len() > MAX_SEALED_BYTES {
        return Err(IdentityError::InsecurePath);
    }
    let mut bytes = Vec::with_capacity(opened.len() as usize);
    Read::take(&mut file, MAX_SEALED_BYTES + 1)
        .read_to_end(&mut bytes)
        .map_err(|_| IdentityError::Io)?;
    if bytes.len() as u64 > MAX_SEALED_BYTES {
        return Err(IdentityError::Unreadable);
    }
    Ok(Some(bytes))
}

fn open_without_following(path: &Path) -> Result<File, IdentityError> {
    let mut options = OpenOptions::new();
    options.read(true);
    // FILE_FLAG_OPEN_REPARSE_POINT: abre o proprio link, em vez do alvo.
    #[cfg(windows)]
    std::os::windows::fs::OpenOptionsExt::custom_flags(&mut options, 0x0020_0000);
    options.open(path).map_err(|_| IdentityError::Io)
}

/// Grava `bytes` como `name` sem nunca substituir um arquivo existente.
fn write_new(dir: &Path, name: &str, bytes: &[u8]) -> Result<Written, IdentityError> {
    let mut suffix = [0_u8; 8];
    SystemRandom::new()
        .fill(&mut suffix)
        .map_err(|_| IdentityError::Io)?;
    let suffix: String = suffix.iter().map(|byte| format!("{byte:02x}")).collect();
    let temporary = dir.join(format!(".{name}.{suffix}.tmp"));
    let mut options = OpenOptions::new();
    options.write(true).create_new(true);
    #[cfg(unix)]
    std::os::unix::fs::OpenOptionsExt::mode(&mut options, 0o600);
    let result = (|| {
        let mut file = options.open(&temporary)?;
        file.write_all(bytes)?;
        file.sync_all()?;
        fs::hard_link(&temporary, dir.join(name))
    })();
    let _ = fs::remove_file(&temporary);
    match result {
        Ok(()) => {
            sync_dir(dir)?;
            Ok(Written::Created)
        }
        Err(error) if error.kind() == std::io::ErrorKind::AlreadyExists => {
            Ok(Written::AlreadyExists)
        }
        Err(_) => Err(IdentityError::Io),
    }
}

/// Grava `bytes` como `name` SUBSTITUINDO o existente de forma atomica (`rename` por cima): ou fica o
/// conteudo antigo ou o novo, nunca um arquivo pela metade.
fn write_replace(dir: &Path, name: &str, bytes: &[u8]) -> Result<(), IdentityError> {
    let mut suffix = [0_u8; 8];
    SystemRandom::new()
        .fill(&mut suffix)
        .map_err(|_| IdentityError::Io)?;
    let suffix: String = suffix.iter().map(|byte| format!("{byte:02x}")).collect();
    let temporary = dir.join(format!(".{name}.{suffix}.tmp"));
    let mut options = OpenOptions::new();
    options.write(true).create_new(true);
    #[cfg(unix)]
    std::os::unix::fs::OpenOptionsExt::mode(&mut options, 0o600);
    let result = (|| {
        let mut file = options.open(&temporary)?;
        file.write_all(bytes)?;
        file.sync_all()?;
        fs::rename(&temporary, dir.join(name))
    })();
    if result.is_err() {
        let _ = fs::remove_file(&temporary);
        return Err(IdentityError::Io);
    }
    sync_dir(dir)
}

fn remove_if_exists(path: &Path) -> Result<(), IdentityError> {
    match fs::remove_file(path) {
        Ok(()) => Ok(()),
        Err(error) if error.kind() == std::io::ErrorKind::NotFound => Ok(()),
        Err(_) => Err(IdentityError::Io),
    }
}

#[cfg(unix)]
fn sync_dir(dir: &Path) -> Result<(), IdentityError> {
    File::open(dir)
        .and_then(|handle| handle.sync_all())
        .map_err(|_| IdentityError::Io)
}

#[cfg(not(unix))]
fn sync_dir(_dir: &Path) -> Result<(), IdentityError> {
    Ok(())
}

// ---- segredo mestre da instancia ------------------------------------------

/// Carrega o segredo mestre protegido pela plataforma. Nunca cria: perder o
/// segredo e falha visivel, nao motivo para gerar outro e deixar os spools
/// ilegiveis.
pub fn load_master_key(state_dir: &Path) -> Result<MasterKeyProvider, IdentityError> {
    #[cfg(windows)]
    {
        let blob = read_regular(&state_dir.join(MASTER_KEY_FILE))?.ok_or(IdentityError::Missing)?;
        crate::key_provider::windows_dpapi::load_master_key(&blob).map_err(IdentityError::from)
    }
    #[cfg(target_os = "linux")]
    {
        let _ = state_dir;
        crate::key_provider::from_systemd_credentials().map_err(IdentityError::from)
    }
    #[cfg(not(any(windows, target_os = "linux")))]
    {
        let _ = state_dir;
        Err(IdentityError::Key(KeyProviderError::Unavailable))
    }
}

/// Windows: cria o segredo mestre protegido por DPAPI (conta do servico). Recusa
/// se ja existir. No Linux o operador fornece a credencial via systemd.
#[cfg(windows)]
pub fn init_master_key(state_dir: &Path) -> Result<(), IdentityError> {
    ensure_private_dir(state_dir)?;
    let mut master = Zeroizing::new([0_u8; 32]);
    SystemRandom::new()
        .fill(&mut master[..])
        .map_err(|_| IdentityError::Io)?;
    let blob = crate::key_provider::windows_dpapi::protect_master_key(&master)?;
    match write_new(state_dir, MASTER_KEY_FILE, &blob)? {
        Written::Created => Ok(()),
        Written::AlreadyExists => Err(IdentityError::AlreadyEnrolled),
    }
}
