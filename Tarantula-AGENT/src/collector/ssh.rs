//! Transporte SSH do coletor (03-T5, DEC-127): `SshTransport` implementa `Transport` sobre a crate
//! `russh` (backend `ring`). O motor de coleta continua ignorante do protocolo.
//!
//! Contrato de seguranca:
//! * **Chave de host antes de qualquer credencial.** `check_server_key` consulta `HostKeyCheck`
//!   durante a negociacao; chave nao aprovada encerra a conexao ANTES da autenticacao (a senha
//!   nunca sai). Certificados de host nao sao avaliados (recusados).
//! * **Algoritmos.** Lista moderna por padrao (kex curve25519/ecdh-nistp/DH sha2, chacha20/aes-gcm/
//!   aes-ctr, hmac-sha2 etm, host key ed25519/ecdsa/rsa-sha2). O perfil legado (SHA-1, CBC,
//!   `ssh-rsa`) so existe se o chamador pedir `AlgorithmProfile::Legacy` para o ativo.
//! * **Uma tentativa de credencial por conexao**, contada no SQLite ANTES do envio
//!   (`AuthAttempts`): ao chegar no limite o AGENT para de tentar ate o resfriamento, em vez de
//!   bloquear a conta do equipamento. Sem fallback entre metodos.
//! * **Sem segredo em erro ou log**: `SshError` so tem codigos estaticos; `Debug` de
//!   `SshAuth`/`SshConfig` nao mostra valores; nada do que o servidor envia entra em erro.
//! * **Sem PTY por padrao**: abre canal `shell` (as personas tem `PermitTTY no`). O terminal interativo
//!   (05-T8) liga `SshConfig::pty`: o canal pede `pty-req` e `shell`, cada um com a sua resposta esperada, e
//!   nada mais (nem `exec`, nem `subsystem`, nem `env`, nem encaminhamento). stdout e stderr do equipamento
//!   sao a mesma sessao de texto.
//! * `read_chunk` e cancel-safe: os bytes recebidos ficam em `pending` ANTES de qualquer outro
//!   ponto de espera, e o unico `await` cancelavel e `Channel::wait` (fila `mpsc`).

use std::{
    fmt,
    net::SocketAddr,
    sync::{Arc, Mutex},
    time::Duration,
};

use russh::{
    Channel, ChannelMsg, Disconnect, Preferred, SshId, cipher,
    client::{self, Handle, Msg},
    kex,
    keys::{self, Algorithm, EcdsaCurve, HashAlg, PrivateKeyWithHashAlg, PublicKeyOrCertificate},
    mac,
};
use zeroize::Zeroizing;

use super::{
    Credentials, Transport, TransportError,
    host_keys::{Fingerprint, HostKeyCheck, HostKeyReject, SeenKey},
};
use crate::spool::OrganizationStore;

/// Maior linha enviada de uma vez (o motor limita a 4 KiB; folga para o fim de linha).
const MAX_LINE_BYTES: usize = 8 * 1024;
const MAX_KEY_BYTES: usize = 64;
/// Chave privada e frase: mesmo teto do perfil de credencial do SERVER (16 KiB).
const MAX_PRIVATE_KEY_BYTES: usize = 16 * 1024;
const CLOSE_GRACE: Duration = Duration::from_secs(2);

/// Conjunto de algoritmos oferecido ao equipamento.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum AlgorithmProfile {
    /// Padrao: so algoritmos modernos.
    Modern,
    /// Opt-in por ativo/modelo: a lista moderna MAIS group14-sha1/group1-sha1, aes-cbc,
    /// hmac-sha1 e `ssh-rsa` (SHA-1), na ordem de menor preferencia. Um equipamento que oferece
    /// algo moderno continua negociando o moderno.
    Legacy,
    /// Diagnostico: SOMENTE os algoritmos legados. Prova que o cliente negocia o conjunto antigo
    /// (uma persona aditiva negociaria o moderno com `Legacy`). Nao e perfil de producao: so existe
    /// em testes e com a feature `diagnostics` (desligada por padrao).
    #[cfg(any(test, feature = "diagnostics"))]
    LegacyOnly,
}

/// Nome do TIPO de chave de host de um algoritmo de assinatura (`rsa-sha2-512` e `ssh-rsa` sao a
/// mesma chave `ssh-rsa`).
fn key_type_name(algorithm: &Algorithm) -> String {
    match algorithm {
        Algorithm::Rsa { .. } => "ssh-rsa".to_owned(),
        other => other.to_string(),
    }
}

/// Assinatura RSA com SHA-1 (`ssh-rsa`) so no perfil legado; o moderno a recusa (B3).
fn rsa_signature_allowed(profile: AlgorithmProfile, hash: Option<HashAlg>) -> bool {
    hash.is_some() || profile != AlgorithmProfile::Modern
}

impl AlgorithmProfile {
    fn legacy_only(self) -> bool {
        #[cfg(any(test, feature = "diagnostics"))]
        {
            self == Self::LegacyOnly
        }
        #[cfg(not(any(test, feature = "diagnostics")))]
        {
            let _ = self;
            false
        }
    }

    pub fn preferred(self) -> Preferred {
        self.preferred_for(&[])
    }

    /// Como `preferred`, mas com os tipos de chave de host JA APROVADOS para o ativo
    /// (`known`, como em `host_keys::approved_algorithms`) na frente da lista, como o OpenSSH faz
    /// com `known_hosts`: o equipamento que tem varias chaves apresenta a que o AGENT conhece, e nao
    /// a primeira da preferencia geral. A ordem relativa do resto e mantida.
    pub fn preferred_for(self, known: &[String]) -> Preferred {
        let modern = !self.legacy_only();
        let legacy = self != Self::Modern;
        let mut kex_list = Vec::new();
        let mut ciphers = Vec::new();
        let mut macs = Vec::new();
        let mut host_keys = Vec::new();
        if modern {
            kex_list.extend([
                kex::CURVE25519,
                kex::CURVE25519_PRE_RFC_8731,
                kex::ECDH_SHA2_NISTP256,
                kex::ECDH_SHA2_NISTP384,
                kex::ECDH_SHA2_NISTP521,
                kex::DH_G16_SHA512,
                kex::DH_G18_SHA512,
                kex::DH_G14_SHA256,
            ]);
            ciphers.extend([
                cipher::CHACHA20_POLY1305,
                cipher::AES_256_GCM,
                cipher::AES_128_GCM,
                cipher::AES_256_CTR,
                cipher::AES_192_CTR,
                cipher::AES_128_CTR,
            ]);
            macs.extend([
                mac::HMAC_SHA512_ETM,
                mac::HMAC_SHA256_ETM,
                mac::HMAC_SHA512,
                mac::HMAC_SHA256,
            ]);
            host_keys.extend([
                Algorithm::Ed25519,
                Algorithm::Ecdsa {
                    curve: EcdsaCurve::NistP256,
                },
                Algorithm::Ecdsa {
                    curve: EcdsaCurve::NistP384,
                },
                Algorithm::Ecdsa {
                    curve: EcdsaCurve::NistP521,
                },
                Algorithm::Rsa {
                    hash: Some(HashAlg::Sha512),
                },
                Algorithm::Rsa {
                    hash: Some(HashAlg::Sha256),
                },
            ]);
        }
        if legacy {
            kex_list.extend([kex::DH_G14_SHA1, kex::DH_G1_SHA1]);
            ciphers.extend([
                cipher::AES_128_CBC,
                cipher::AES_192_CBC,
                cipher::AES_256_CBC,
            ]);
            macs.extend([mac::HMAC_SHA1_ETM, mac::HMAC_SHA1]);
            host_keys.push(Algorithm::Rsa { hash: None });
        }
        // Extensoes do protocolo (mitigacao do Terrapin e lista de algoritmos de assinatura).
        kex_list.extend([
            kex::EXTENSION_SUPPORT_AS_CLIENT,
            kex::EXTENSION_OPENSSH_STRICT_KEX_AS_CLIENT,
        ]);
        let (mut first, rest): (Vec<Algorithm>, Vec<Algorithm>) = host_keys
            .into_iter()
            .partition(|algorithm| known.contains(&key_type_name(algorithm)));
        first.extend(rest);
        let host_keys = first;
        Preferred {
            kex: kex_list.into(),
            key: host_keys.into(),
            host_key_certificates: Vec::new().into(),
            cipher: ciphers.into(),
            mac: macs.into(),
            compression: vec![russh::compression::NONE].into(),
        }
    }
}

#[derive(Clone)]
pub struct SshConfig {
    /// Endereco ja resolvido (o transporte nao faz DNS).
    pub address: SocketAddr,
    /// TCP + negociacao de algoritmos e chave de host.
    pub connect_timeout: Duration,
    /// Autenticacao + abertura do canal.
    pub auth_timeout: Duration,
    /// Ociosidade maxima sem nenhum pacote do equipamento (inclui respostas de keepalive).
    pub idle_timeout: Duration,
    pub keepalive: Duration,
    pub profile: AlgorithmProfile,
    /// Tipos de chave de host ja aprovados para o ativo (`HostKeyBinding::approved_algorithms`):
    /// vao primeiro na negociacao. Vazio = ordem geral do perfil.
    pub known_host_key_algorithms: Vec<String>,
    /// Aceita chave RSA do CLIENTE (perfil `ssh_key` com chave RSA). Padrao `false`: a assinatura
    /// com chave privada RSA usa a crate `rsa` (RUSTSEC-2023-0071, sem correcao); prefira
    /// Ed25519 ou ECDSA. Habilitar e uma decisao explicita por credencial/ativo.
    pub allow_rsa_client_key: bool,
    /// Terminal interativo (05-T8): pede um PTY antes do `shell`. `None` (padrao): so `shell`, como a coleta.
    pub pty: Option<PtyRequest>,
}

/// O pseudo-terminal que o terminal remoto pede ao equipamento. O `TERM` e fixo (nunca vem do usuario).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct PtyRequest {
    pub cols: u32,
    pub rows: u32,
}

/// O unico `TERM` que o AGENT declara.
pub const PTY_TERM: &str = "xterm-256color";

impl SshConfig {
    pub fn new(address: SocketAddr) -> Self {
        Self {
            address,
            connect_timeout: Duration::from_secs(10),
            auth_timeout: Duration::from_secs(15),
            idle_timeout: Duration::from_secs(300),
            keepalive: Duration::from_secs(30),
            profile: AlgorithmProfile::Modern,
            known_host_key_algorithms: Vec::new(),
            allow_rsa_client_key: false,
            pty: None,
        }
    }
}

impl fmt::Debug for SshConfig {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(
            formatter,
            "SshConfig({} profile={:?})",
            self.address, self.profile
        )
    }
}

/// Como o AGENT se autentica. `Debug` nao mostra valores; a memoria e zerada ao descartar
/// (a crate `russh` ainda copia a senha ao envia-la: ver `docs/desenvolvimento/agent-ssh.md`).
pub enum SshAuth {
    Password {
        username: Zeroizing<String>,
        password: Zeroizing<String>,
    },
    /// Chave privada em texto OpenSSH/PEM (perfil `ssh_key`), com a frase se cifrada.
    PublicKey {
        username: Zeroizing<String>,
        private_key: Zeroizing<String>,
        passphrase: Option<Zeroizing<String>>,
    },
}

impl SshAuth {
    /// Usuario e senha de `Credentials` (o `enable` e do modelo, nao do transporte).
    pub fn password_from(credentials: &Credentials) -> Result<Self, SshError> {
        match (&credentials.username, &credentials.password) {
            (Some(username), Some(password)) => Ok(Self::Password {
                username: username.clone(),
                password: password.clone(),
            }),
            _ => Err(SshError::MissingCredential),
        }
    }

    fn username(&self) -> &str {
        match self {
            Self::Password { username, .. } | Self::PublicKey { username, .. } => username,
        }
    }
}

impl fmt::Debug for SshAuth {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        formatter.write_str(match self {
            Self::Password { .. } => "SshAuth::Password(<redacted>)",
            Self::PublicKey { .. } => "SshAuth::PublicKey(<redacted>)",
        })
    }
}

/// Falha de conexao. Codigos estaticos: nunca carregam dados do equipamento nem credenciais.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum SshError {
    /// TCP: `connect_refused`, `connect_timeout`, `connect_io`.
    Connect(&'static str),
    /// Negociacao falhou (`handshake_timeout`, `handshake_io`, ...).
    Handshake(&'static str),
    NoCommonAlgorithm,
    /// Chave de host recusada antes de qualquer credencial.
    HostKey(HostKeyReject),
    MissingCredential,
    /// A chave privada nao abre (formato, frase ou tamanho).
    InvalidKey(&'static str),
    /// Chave RSA de cliente recusada por padrao (RUSTSEC-2023-0071): ver `allow_rsa_client_key`.
    RsaClientKeyNotAllowed,
    /// O servidor so aceita `ssh-rsa` com SHA-1 e o perfil e o moderno.
    RsaSha1Refused,
    /// O equipamento recusou a credencial.
    AuthRejected,
    /// Limite local de falhas atingido: nenhuma credencial foi enviada.
    AuthBlocked,
    Channel(&'static str),
    /// SQLite do contador de falhas indisponivel: sem como contar, nao tenta.
    Store,
}

impl SshError {
    pub fn code(&self) -> &'static str {
        match self {
            Self::Connect(code) | Self::Handshake(code) | Self::InvalidKey(code) => code,
            Self::Channel(code) => code,
            Self::NoCommonAlgorithm => "no_common_algorithm",
            Self::HostKey(reject) => reject.code(),
            Self::MissingCredential => "missing_credential",
            Self::RsaClientKeyNotAllowed => "rsa_client_key_not_allowed",
            Self::RsaSha1Refused => "rsa_sha1_refused",
            Self::AuthRejected => "auth_rejected",
            Self::AuthBlocked => "auth_blocked",
            Self::Store => "ssh_store_error",
        }
    }
}

impl fmt::Display for SshError {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::RsaClientKeyNotAllowed => formatter.write_str(
                "rsa_client_key_not_allowed: RSA client keys are refused by default (RUSTSEC-2023-0071 in the rsa crate, no fix); use an Ed25519 or ECDSA key, or set allow_rsa_client_key for this credential",
            ),
            Self::RsaSha1Refused => formatter.write_str(
                "rsa_sha1_refused: the device accepts only ssh-rsa with SHA-1 and the profile is Modern; use the Legacy profile for this asset or an Ed25519/ECDSA key",
            ),
            _ => formatter.write_str(self.code()),
        }
    }
}

impl std::error::Error for SshError {}

/// Contador local de falhas de autenticacao por ativo e perfil de credencial (nao e segredo:
/// `credential_ref` = id do perfil + revisao do segredo, para que trocar a credencial zere a
/// contagem). `max_failures == 0` bloqueia sempre (falha fechada).
pub struct AuthAttempts<'a> {
    pub store: &'a OrganizationStore,
    pub asset_id: &'a str,
    pub credential_ref: &'a str,
    /// Falhas consecutivas toleradas antes de parar de tentar.
    pub max_failures: u32,
    /// Depois de quantos segundos da ultima tentativa uma nova e permitida.
    pub cooldown_secs: i64,
    pub now_unix: i64,
}

impl AuthAttempts<'_> {
    fn blocked(&self, failures: i64, last_attempt: i64) -> bool {
        // Limite zero nao e "sem limite": e "nenhuma tentativa" (falha fechada), com ou sem linha.
        self.max_failures == 0
            || (failures >= i64::from(self.max_failures)
                && self.now_unix < last_attempt.saturating_add(self.cooldown_secs))
    }

    async fn row(&self) -> Result<Option<(i64, i64)>, SshError> {
        sqlx::query_as::<_, (i64, i64)>(
            "SELECT failures, last_attempt_unix FROM ssh_auth_failures WHERE asset_id = ? AND credential_ref = ?",
        )
        .bind(self.asset_id)
        .bind(self.credential_ref)
        .fetch_optional(self.store.pool())
        .await
        .map_err(|_| SshError::Store)
    }

    /// Falhas consecutivas registradas (0 se nao ha linha).
    pub async fn failures(&self) -> Result<u32, SshError> {
        Ok(self.row().await?.map_or(0, |(failures, _)| {
            u32::try_from(failures).unwrap_or(u32::MAX)
        }))
    }

    /// Sem efeito: `Err(AuthBlocked)` se o limite ja foi atingido (antes de abrir a conexao).
    async fn ensure_open(&self) -> Result<(), SshError> {
        match self.row().await? {
            row if self.blocked(
                row.map_or(0, |(failures, _)| failures),
                row.map_or(0, |(_, last)| last),
            ) =>
            {
                Err(SshError::AuthBlocked)
            }
            _ => Ok(()),
        }
    }

    /// Atomico: recusa se bloqueado; senao conta a tentativa ANTES de a credencial ser enviada.
    async fn begin_attempt(&self) -> Result<(), SshError> {
        let mut transaction = self
            .store
            .pool()
            .begin()
            .await
            .map_err(|_| SshError::Store)?;
        let current = sqlx::query_as::<_, (i64, i64)>(
            "SELECT failures, last_attempt_unix FROM ssh_auth_failures WHERE asset_id = ? AND credential_ref = ?",
        )
        .bind(self.asset_id)
        .bind(self.credential_ref)
        .fetch_optional(&mut *transaction)
        .await
        .map_err(|_| SshError::Store)?;
        let (failures, last) = current.unwrap_or((0, 0));
        if self.blocked(failures, last) {
            return Err(SshError::AuthBlocked);
        }
        sqlx::query(
            "INSERT INTO ssh_auth_failures (asset_id, credential_ref, failures, last_attempt_unix) VALUES (?1, ?2, 1, ?3) ON CONFLICT (asset_id, credential_ref) DO UPDATE SET failures = failures + 1, last_attempt_unix = ?3",
        )
        .bind(self.asset_id)
        .bind(self.credential_ref)
        .bind(self.now_unix)
        .execute(&mut *transaction)
        .await
        .map_err(|_| SshError::Store)?;
        transaction.commit().await.map_err(|_| SshError::Store)
    }

    async fn record_success(&self) -> Result<(), SshError> {
        sqlx::query("DELETE FROM ssh_auth_failures WHERE asset_id = ? AND credential_ref = ?")
            .bind(self.asset_id)
            .bind(self.credential_ref)
            .execute(self.store.pool())
            .await
            .map(|_| ())
            .map_err(|_| SshError::Store)
    }
}

/// Algoritmos que a negociacao escolheu (nomes do protocolo, publicos).
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Negotiated {
    pub kex: String,
    pub host_key: String,
    pub cipher: String,
    pub mac: String,
}

#[derive(Debug)]
enum HandlerError {
    Ssh(russh::Error),
    HostKey(HostKeyReject),
}

impl From<russh::Error> for HandlerError {
    fn from(error: russh::Error) -> Self {
        Self::Ssh(error)
    }
}

struct SshHandler {
    check: Box<dyn HostKeyCheck>,
    negotiated: Arc<Mutex<Option<Negotiated>>>,
}

impl client::Handler for SshHandler {
    type Error = HandlerError;

    async fn check_server_key(
        &mut self,
        server_public_key: &PublicKeyOrCertificate,
    ) -> Result<bool, Self::Error> {
        let PublicKeyOrCertificate::PublicKey { key, .. } = server_public_key else {
            return Err(HandlerError::HostKey(HostKeyReject::UnsupportedKey));
        };
        let fingerprint = Fingerprint::parse(&key.fingerprint(HashAlg::Sha256).to_string())
            .ok_or(HandlerError::HostKey(HostKeyReject::UnsupportedKey))?;
        let seen = SeenKey {
            algorithm: key.algorithm().to_string(),
            fingerprint,
        };
        // `Ok(())` e a UNICA via para `true`; qualquer recusa vira erro e encerra a negociacao.
        self.check
            .check(seen)
            .await
            .map(|()| true)
            .map_err(HandlerError::HostKey)
    }

    async fn kex_done(
        &mut self,
        _shared_secret: Option<&[u8]>,
        names: &russh::Names,
        _session: &mut client::Session,
    ) -> Result<(), Self::Error> {
        if let Ok(mut slot) = self.negotiated.lock() {
            *slot = Some(Negotiated {
                kex: names.kex.as_ref().to_owned(),
                host_key: names.key.to_string(),
                cipher: names.cipher.as_ref().to_owned(),
                mac: names.server_mac.as_ref().to_owned(),
            });
        }
        Ok(())
    }
}

fn map_russh(error: &russh::Error) -> SshError {
    use russh::Error as E;
    match error {
        E::NoCommonAlgo { .. } => SshError::NoCommonAlgorithm,
        E::IO(_) => SshError::Handshake("handshake_io"),
        E::Disconnect | E::HUP => SshError::Handshake("handshake_disconnected"),
        E::ConnectionTimeout | E::KeepaliveTimeout | E::InactivityTimeout | E::Elapsed(_) => {
            SshError::Handshake("handshake_timeout")
        }
        E::WrongServerSig => SshError::Handshake("bad_server_signature"),
        _ => SshError::Handshake("handshake_protocol"),
    }
}

fn map_handler(error: HandlerError) -> SshError {
    match error {
        HandlerError::HostKey(reject) => SshError::HostKey(reject),
        HandlerError::Ssh(error) => map_russh(&error),
    }
}

pub struct SshTransport {
    handle: Handle<SshHandler>,
    channel: Channel<Msg>,
    /// Bytes ja recebidos e ainda nao entregues ao motor (`pending[..]`).
    pending: Vec<u8>,
    ended: bool,
    /// Um envio foi cancelado no meio: a sessao pode ter uma linha pela metade.
    send_interrupted: bool,
    negotiated: Option<Negotiated>,
}

impl SshTransport {
    /// Conecta, confere a chave de host, autentica UMA vez e abre o canal `shell`.
    pub async fn connect(
        config: &SshConfig,
        auth: &SshAuth,
        host_check: Box<dyn HostKeyCheck>,
        attempts: &AuthAttempts<'_>,
    ) -> Result<Self, SshError> {
        // Bloqueio local primeiro: com o limite atingido (ou zero) nada mais acontece, nem abrir a
        // chave privada, nem rede.
        attempts.ensure_open().await?;
        if auth.username().is_empty() || auth.username().len() > 256 {
            return Err(SshError::MissingCredential);
        }
        // A chave privada se abre antes de qualquer rede ou contagem: chave ruim nao e falha de login.
        let private_key = match auth {
            SshAuth::PublicKey {
                private_key,
                passphrase,
                ..
            } => {
                if private_key.len() > MAX_PRIVATE_KEY_BYTES {
                    return Err(SshError::InvalidKey("key_too_large"));
                }
                let key = keys::decode_secret_key(
                    private_key.as_str(),
                    passphrase.as_ref().map(|value| value.as_str()),
                )
                .map_err(|_| SshError::InvalidKey("key_unreadable"))?;
                Some(Arc::new(key))
            }
            SshAuth::Password { .. } => None,
        };
        let rsa_client_key = private_key
            .as_ref()
            .is_some_and(|key| matches!(key.algorithm(), Algorithm::Rsa { .. }));
        if rsa_client_key && !config.allow_rsa_client_key {
            return Err(SshError::RsaClientKeyNotAllowed);
        }

        let stream = match tokio::time::timeout(
            config.connect_timeout,
            tokio::net::TcpStream::connect(config.address),
        )
        .await
        {
            Err(_) => return Err(SshError::Connect("connect_timeout")),
            Ok(Err(error)) if error.kind() == std::io::ErrorKind::ConnectionRefused => {
                return Err(SshError::Connect("connect_refused"));
            }
            Ok(Err(_)) => return Err(SshError::Connect("connect_io")),
            Ok(Ok(stream)) => stream,
        };
        let _ = stream.set_nodelay(true);
        let russh_config = Arc::new(client::Config {
            client_id: SshId::Standard("SSH-2.0-Tarantula-AGENT".into()),
            preferred: config
                .profile
                .preferred_for(&config.known_host_key_algorithms),
            keepalive_interval: Some(config.keepalive),
            keepalive_max: 3,
            inactivity_timeout: Some(config.idle_timeout),
            ..client::Config::default()
        });
        let negotiated = Arc::new(Mutex::new(None));
        let handler = SshHandler {
            check: host_check,
            negotiated: negotiated.clone(),
        };
        let mut handle = tokio::time::timeout(
            config.connect_timeout,
            client::connect_stream(russh_config, stream, handler),
        )
        .await
        .map_err(|_| SshError::Handshake("handshake_timeout"))?
        .map_err(map_handler)?;

        // Assinatura RSA: o hash e escolhido ANTES de contar a tentativa; SHA-1 so no perfil legado.
        let rsa_hash = if rsa_client_key {
            let hash = tokio::time::timeout(config.auth_timeout, handle.best_supported_rsa_hash())
                .await
                .map_err(|_| SshError::Handshake("auth_timeout"))?
                .map_err(|error| map_russh(&error))?
                .flatten();
            if !rsa_signature_allowed(config.profile, hash) {
                let _ = tokio::time::timeout(
                    CLOSE_GRACE,
                    handle.disconnect(Disconnect::ByApplication, "", "en"),
                )
                .await;
                return Err(SshError::RsaSha1Refused);
            }
            hash
        } else {
            None
        };
        // A partir daqui a credencial vai ao equipamento: a tentativa e contada ANTES.
        attempts.begin_attempt().await?;
        let username = auth.username().to_owned();
        let outcome = tokio::time::timeout(config.auth_timeout, async {
            match (auth, &private_key) {
                (SshAuth::Password { password, .. }, _) => {
                    handle
                        .authenticate_password(username, password.as_str().to_owned())
                        .await
                }
                (SshAuth::PublicKey { .. }, Some(key)) => {
                    handle
                        .authenticate_publickey(
                            username,
                            PrivateKeyWithHashAlg::new(key.clone(), rsa_hash),
                        )
                        .await
                }
                (SshAuth::PublicKey { .. }, None) => Err(russh::Error::NoAuthMethod),
            }
        })
        .await
        .map_err(|_| SshError::Handshake("auth_timeout"))?
        .map_err(|error| map_russh(&error))?;
        if !outcome.success() {
            let _ = tokio::time::timeout(
                CLOSE_GRACE,
                handle.disconnect(Disconnect::ByApplication, "", "en"),
            )
            .await;
            return Err(SshError::AuthRejected);
        }
        attempts.record_success().await?;

        let opened = tokio::time::timeout(config.auth_timeout, async {
            handle
                .channel_open_session()
                .await
                .map_err(|_| SshError::Channel("channel_open_failed"))
        })
        .await
        .map_err(|_| SshError::Channel("channel_timeout"))??;
        let mut transport = Self {
            handle,
            channel: opened,
            pending: Vec::new(),
            ended: false,
            send_interrupted: false,
            negotiated: negotiated.lock().ok().and_then(|slot| slot.clone()),
        };
        // O servidor responde a cada pedido; a saida pode chegar antes da resposta. O PTY (se pedido) e
        // respondido ANTES de o `shell` ser pedido: o canal so tem esses dois pedidos, nessa ordem.
        tokio::time::timeout(config.auth_timeout, async {
            if let Some(pty) = config.pty {
                transport
                    .channel
                    .request_pty(true, PTY_TERM, pty.cols, pty.rows, 0, 0, &[])
                    .await
                    .map_err(|_| SshError::Channel("pty_request_failed"))?;
                transport.await_reply("pty_denied").await?;
            }
            transport
                .channel
                .request_shell(true)
                .await
                .map_err(|_| SshError::Channel("shell_request_failed"))?;
            transport.await_reply("shell_denied").await
        })
        .await
        .map_err(|_| SshError::Channel("shell_timeout"))??;
        Ok(transport)
    }

    async fn await_reply(&mut self, denied: &'static str) -> Result<(), SshError> {
        loop {
            match self.channel.wait().await {
                Some(ChannelMsg::Success) => return Ok(()),
                Some(ChannelMsg::Failure) => return Err(SshError::Channel(denied)),
                Some(ChannelMsg::Data { data } | ChannelMsg::ExtendedData { data, .. }) => {
                    self.pending.extend_from_slice(&data);
                    if self.pending.len() > MAX_LINE_BYTES * 64 {
                        return Err(SshError::Channel("shell_flood"));
                    }
                }
                Some(ChannelMsg::Eof | ChannelMsg::Close) | None => {
                    return Err(SshError::Channel("shell_closed"));
                }
                Some(_) => {}
            }
        }
    }

    /// Bytes crus ao equipamento (terminal interativo, 05-T8): sem as checagens de linha da coleta, porque o
    /// que o usuario digita e dele. O chamador limita o tamanho. Nenhum byte e gravado ou registrado aqui.
    pub async fn send_bytes(&mut self, bytes: Vec<u8>) -> Result<(), TransportError> {
        self.send(bytes).await
    }

    /// Novo tamanho da janela do terminal (`window-change`); o chamador ja validou os limites.
    pub async fn window_change(&mut self, cols: u32, rows: u32) -> Result<(), TransportError> {
        if self.ended || self.handle.is_closed() {
            return Err(TransportError::Closed);
        }
        self.channel
            .window_change(cols, rows, 0, 0)
            .await
            .map_err(|_| TransportError::Closed)
    }

    /// Algoritmos escolhidos na negociacao desta sessao.
    pub fn negotiated(&self) -> Option<&Negotiated> {
        self.negotiated.as_ref()
    }

    fn take(&mut self, max_bytes: usize) -> Vec<u8> {
        let count = self.pending.len().min(max_bytes.max(1));
        self.pending.drain(..count).collect()
    }

    async fn send(&mut self, bytes: Vec<u8>) -> Result<(), TransportError> {
        if self.ended || self.handle.is_closed() {
            return Err(TransportError::Closed);
        }
        if self.send_interrupted {
            return Err(TransportError::Io("send_interrupted"));
        }
        self.send_interrupted = true;
        let result = self.channel.data_bytes(bytes).await;
        self.send_interrupted = false;
        result.map_err(|_| TransportError::Closed)
    }
}

impl Transport for SshTransport {
    async fn send_line(&mut self, line: &str) -> Result<(), TransportError> {
        // O transporte nao acredita no chamador: uma quebra de linha embutida viraria outro comando.
        if line.len() > MAX_LINE_BYTES || line.bytes().any(|byte| matches!(byte, b'\r' | b'\n' | 0))
        {
            return Err(TransportError::Io("invalid_line"));
        }
        let mut bytes = Zeroizing::new(Vec::with_capacity(line.len() + 1));
        bytes.extend_from_slice(line.as_bytes());
        bytes.push(b'\n');
        self.send(std::mem::take(&mut *bytes)).await
    }

    async fn send_key(&mut self, key: &str) -> Result<(), TransportError> {
        if key.is_empty() || key.len() > MAX_KEY_BYTES {
            return Err(TransportError::Io("invalid_key"));
        }
        self.send(key.as_bytes().to_vec()).await
    }

    async fn read_chunk(
        &mut self,
        max_bytes: usize,
        timeout: Duration,
    ) -> Result<Vec<u8>, TransportError> {
        if !self.pending.is_empty() {
            return Ok(self.take(max_bytes));
        }
        if self.ended {
            return Err(TransportError::Closed);
        }
        let channel = &mut self.channel;
        let received = tokio::time::timeout(timeout, async {
            loop {
                match channel.wait().await {
                    Some(ChannelMsg::Data { data } | ChannelMsg::ExtendedData { data, .. })
                        if !data.is_empty() =>
                    {
                        return Some(data.to_vec());
                    }
                    Some(ChannelMsg::Eof | ChannelMsg::Close) | None => return None,
                    Some(_) => {}
                }
            }
        })
        .await;
        match received {
            Err(_) => Err(TransportError::Timeout),
            Ok(None) => {
                self.ended = true;
                Err(TransportError::Closed)
            }
            Ok(Some(data)) => {
                self.pending = data;
                Ok(self.take(max_bytes))
            }
        }
    }

    async fn close(&mut self) {
        self.ended = true;
        let _ = tokio::time::timeout(CLOSE_GRACE, self.channel.close()).await;
        let _ = tokio::time::timeout(
            CLOSE_GRACE,
            self.handle.disconnect(Disconnect::ByApplication, "", "en"),
        )
        .await;
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn names(preferred: &Preferred) -> Vec<String> {
        let mut all: Vec<String> = Vec::new();
        all.extend(preferred.kex.iter().map(|name| name.as_ref().to_owned()));
        all.extend(preferred.cipher.iter().map(|name| name.as_ref().to_owned()));
        all.extend(preferred.mac.iter().map(|name| name.as_ref().to_owned()));
        all.extend(preferred.key.iter().map(ToString::to_string));
        all
    }

    const LEGACY_NAMES: [&str; 8] = [
        "diffie-hellman-group1-sha1",
        "diffie-hellman-group14-sha1",
        "aes128-cbc",
        "aes192-cbc",
        "aes256-cbc",
        "hmac-sha1",
        "hmac-sha1-etm@openssh.com",
        "ssh-rsa",
    ];

    #[test]
    fn the_default_profile_offers_nothing_legacy() {
        let offered = names(&AlgorithmProfile::Modern.preferred());
        for legacy in LEGACY_NAMES {
            assert!(!offered.iter().any(|name| name == legacy), "{legacy}");
        }
        for modern in [
            "curve25519-sha256",
            "chacha20-poly1305@openssh.com",
            "hmac-sha2-256-etm@openssh.com",
            "ssh-ed25519",
            "rsa-sha2-512",
            "kex-strict-c-v00@openssh.com",
        ] {
            assert!(offered.iter().any(|name| name == modern), "{modern}");
        }
    }

    #[test]
    fn the_legacy_profile_adds_the_old_set_after_the_modern_one() {
        let preferred = AlgorithmProfile::Legacy.preferred();
        let offered = names(&preferred);
        for legacy in LEGACY_NAMES {
            assert!(offered.iter().any(|name| name == legacy), "{legacy}");
        }
        // Menor preferencia: o primeiro de cada lista continua moderno.
        assert_eq!(preferred.kex[0].as_ref(), "curve25519-sha256");
        assert_eq!(
            preferred.cipher[0].as_ref(),
            "chacha20-poly1305@openssh.com"
        );
        let only = names(&AlgorithmProfile::LegacyOnly.preferred());
        assert!(!only.iter().any(|name| name == "curve25519-sha256"));
        assert!(!only.iter().any(|name| name.starts_with("chacha20")));
    }

    fn host_key_names(preferred: &Preferred) -> Vec<String> {
        preferred.key.iter().map(ToString::to_string).collect()
    }

    #[test]
    fn approved_key_types_are_offered_first_without_widening_the_profile() {
        let general = host_key_names(&AlgorithmProfile::Modern.preferred());
        assert_eq!(general[0], "ssh-ed25519");
        let rsa_first =
            host_key_names(&AlgorithmProfile::Modern.preferred_for(&["ssh-rsa".to_owned()]));
        assert_eq!(rsa_first[..2], ["rsa-sha2-512", "rsa-sha2-256"]);
        assert_eq!(rsa_first[2], "ssh-ed25519", "a ordem do resto se mantem");
        assert_eq!(rsa_first.len(), general.len());
        // Um tipo aprovado que o perfil nao oferece nao entra, e o SHA-1 nunca entra no moderno.
        for known in [vec!["ssh-dss".to_owned()], vec!["ssh-rsa".to_owned()]] {
            let offered = host_key_names(&AlgorithmProfile::Modern.preferred_for(&known));
            assert!(
                !offered
                    .iter()
                    .any(|name| name == "ssh-dss" || name == "ssh-rsa"),
                "{offered:?}"
            );
        }
        let legacy =
            host_key_names(&AlgorithmProfile::Legacy.preferred_for(&["ssh-rsa".to_owned()]));
        assert_eq!(legacy[..3], ["rsa-sha2-512", "rsa-sha2-256", "ssh-rsa"]);
    }

    #[test]
    fn rsa_signatures_with_sha1_exist_only_in_the_legacy_profile() {
        assert!(!rsa_signature_allowed(AlgorithmProfile::Modern, None));
        assert!(rsa_signature_allowed(
            AlgorithmProfile::Modern,
            Some(HashAlg::Sha256)
        ));
        assert!(rsa_signature_allowed(AlgorithmProfile::Legacy, None));
    }

    async fn attempts_store(dir: &std::path::Path) -> OrganizationStore {
        OrganizationStore::open(
            dir,
            crate::spool::OrganizationId::new("org-t").expect("org"),
            Zeroizing::new([3; 32]),
        )
        .await
        .expect("store")
    }

    fn counter<'a>(
        store: &'a OrganizationStore,
        credential_ref: &'a str,
        max_failures: u32,
        now_unix: i64,
    ) -> AuthAttempts<'a> {
        AuthAttempts {
            store,
            asset_id: "asset-1",
            credential_ref,
            max_failures,
            cooldown_secs: 600,
            now_unix,
        }
    }

    #[tokio::test]
    async fn a_zero_limit_blocks_with_or_without_a_row() {
        let dir = tempfile::tempdir().unwrap();
        let store = attempts_store(dir.path()).await;
        let zero = counter(&store, "cred", 0, 1_000);
        assert_eq!(zero.ensure_open().await, Err(SshError::AuthBlocked));
        assert_eq!(zero.begin_attempt().await, Err(SshError::AuthBlocked));
        assert_eq!(zero.failures().await, Ok(0), "nada foi contado nem enviado");
        // Com uma linha de falhas anteriores e o resfriamento ja vencido, zero continua bloqueando.
        counter(&store, "cred", 5, 1_000)
            .begin_attempt()
            .await
            .unwrap();
        assert_eq!(
            counter(&store, "cred", 0, 1_000_000).ensure_open().await,
            Err(SshError::AuthBlocked)
        );
    }

    #[tokio::test]
    async fn attempts_are_counted_before_sending_block_at_the_limit_and_resume_after_cooldown() {
        let dir = tempfile::tempdir().unwrap();
        let store = attempts_store(dir.path()).await;
        counter(&store, "cred", 2, 1_000)
            .begin_attempt()
            .await
            .unwrap();
        counter(&store, "cred", 2, 1_001)
            .begin_attempt()
            .await
            .unwrap();
        assert_eq!(counter(&store, "cred", 2, 1_002).failures().await, Ok(2));
        // No limite: nem a verificacao nem a tentativa passam, e nada e contado.
        let blocked = counter(&store, "cred", 2, 1_002);
        assert_eq!(blocked.ensure_open().await, Err(SshError::AuthBlocked));
        assert_eq!(blocked.begin_attempt().await, Err(SshError::AuthBlocked));
        assert_eq!(blocked.failures().await, Ok(2));
        // Um relogio que volta nao libera.
        assert_eq!(
            counter(&store, "cred", 2, 10).ensure_open().await,
            Err(SshError::AuthBlocked)
        );
        // O resfriamento conta desde a ULTIMA tentativa e e exclusivo no fim: 1_001 + 600.
        assert_eq!(
            counter(&store, "cred", 2, 1_600).ensure_open().await,
            Err(SshError::AuthBlocked)
        );
        counter(&store, "cred", 2, 1_601)
            .ensure_open()
            .await
            .unwrap();
        // Liberado uma vez: a proxima falha bloqueia de novo (a contagem nao foi zerada).
        counter(&store, "cred", 2, 1_601)
            .begin_attempt()
            .await
            .unwrap();
        assert_eq!(
            counter(&store, "cred", 2, 1_602).ensure_open().await,
            Err(SshError::AuthBlocked)
        );
        // Outra credencial do mesmo ativo tem a sua propria contagem; o sucesso zera so a dela.
        counter(&store, "other", 2, 1_602)
            .ensure_open()
            .await
            .unwrap();
        counter(&store, "cred", 2, 1_602)
            .record_success()
            .await
            .unwrap();
        assert_eq!(counter(&store, "cred", 2, 1_602).failures().await, Ok(0));
        counter(&store, "cred", 2, 1_602)
            .ensure_open()
            .await
            .unwrap();
    }

    #[test]
    fn debug_and_errors_never_show_secrets() {
        let auth = SshAuth::Password {
            username: Zeroizing::new("admin".to_owned()),
            password: Zeroizing::new("hunter2-secret".to_owned()),
        };
        let key = SshAuth::PublicKey {
            username: Zeroizing::new("admin".to_owned()),
            private_key: Zeroizing::new("-----BEGIN PRIVATE KEY-----".to_owned()),
            passphrase: Some(Zeroizing::new("frase-secreta".to_owned())),
        };
        for text in [format!("{auth:?}"), format!("{key:?}")] {
            assert!(
                !text.contains("hunter2") && !text.contains("frase") && !text.contains("BEGIN")
            );
        }
        for error in [
            SshError::AuthRejected,
            SshError::AuthBlocked,
            SshError::NoCommonAlgorithm,
            SshError::InvalidKey("key_unreadable"),
            SshError::HostKey(HostKeyReject::Unapproved),
        ] {
            assert!(
                error
                    .code()
                    .chars()
                    .all(|c| c.is_ascii_lowercase() || c == '_')
            );
        }
    }
}
