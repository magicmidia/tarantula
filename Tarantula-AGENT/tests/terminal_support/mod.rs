//! Support of the terminal suites (05-T8): a TEST SSH server in process (`russh::server`, loopback, a test host key)
//! that records every request the AGENT makes (the persona is the spy: how many TCP connections, how many
//! passwords, which channel requests), a signed package installed in a real SQLite store, a vault with the
//! credential, a clock the tests move, and a SERVER of test that signs `TerminalAuthorization` with ANY label.
//! Nothing here touches the network beyond 127.0.0.1 and no key below is a secret (the host keys are throwaway
//! test fixtures).
#![allow(dead_code)]

use std::{
    net::SocketAddr,
    sync::{
        Arc, Mutex,
        atomic::{AtomicBool, AtomicI64, AtomicUsize, Ordering},
    },
    time::Duration,
};

use ring::signature::{Ed25519KeyPair, KeyPair};
use russh::{
    ChannelId, Pty,
    keys::{HashAlg, decode_secret_key},
    server::{self, Auth, Config, Handler, Msg, Session},
};
use tarantula_agent::{
    jobs::OrgJobs,
    log::Logger,
    package::{PackageVerifier, accept, key_id_of},
    protocol::{
        AssetAssignment, CredentialReference, ExpirationPolicy, HostKeyEntry, OperationPackage,
        OperationPackageBody, TerminalAuthorization, TerminalAuthorizationBody, TerminalMode,
        TerminalOpen, TerminalTransport, agent_frame, agent_frame::Body,
    },
    spool::{OrganizationId, OrganizationStore},
    terminal::{Limits, Org, Terminal, TerminalConfig},
    terminal_gate::{Gate, TargetPolicy, TerminalVerifier},
    trusted_time::{TimeEvidence, TrustedTime, TrustedTimeGuard},
    vault::{
        CredentialSource, ExpirationScope, LocalVault, OrganizationVaultPolicy, TimeSource,
        VaultMode,
    },
};
use tarantula_contracts::{
    operation_package::{codec::encode_body, signing_input as package_signing_input},
    terminal::encode_body as encode_terminal_body,
};
use tarantula_server::credential_delivery::bundle_plaintext;
use tokio::{sync::mpsc, task::JoinHandle};
use zeroize::Zeroizing;

pub const ORG: &str = "org-term";
pub const AGENT: [u8; 16] = [0xa7; 16];
pub const ASSET: &str = "asset-1";
pub const READ_CREDENTIAL: &str = "cred-read";
pub const WRITE_CREDENTIAL: &str = "cred-write";
pub const USER: &str = "ops";
/// The password of the persona. It must never appear in a frame, a log or the SQLite (the sweeps look for it).
pub const PASSWORD: &str = "PW-sentinel-Qm7x2-terminal";
/// What a "user" types in the tests: the sweeps look for it too.
pub const KEYSTROKES: &str = "KEYS-sentinel-Rz4w9";
pub const NOW: i64 = 1_800_000_000;

/// The label of the terminal, written out here (not read from the contract): this file is independent of the code
/// that verifies. The two other labels are the ones a hostile or confused SERVER could sign with.
pub const TERMINAL_LABEL: &[u8] = b"tarantula/terminal-authorization/signature/v1\0";
pub const PACKAGE_LABEL: &[u8] = b"tarantula/operation-package/signature/v1\0";
pub const WRITE_LABEL: &[u8] = b"tarantula/write-authorization/signature/v1\0";

/// Two throwaway ed25519 host keys (generated for these tests with `ssh-keygen`; they protect nothing).
pub const HOST_KEY_A: &str = "-----BEGIN OPENSSH PRIVATE KEY-----
b3BlbnNzaC1rZXktdjEAAAAABG5vbmUAAAAEbm9uZQAAAAAAAAABAAAAMwAAAAtzc2gtZW
QyNTUxOQAAACDZfzZcN1stzGsDW5FfTIkQflIgi+7vCZg7ckl0DMTMDwAAAKDUB7wY1Ae8
GAAAAAtzc2gtZWQyNTUxOQAAACDZfzZcN1stzGsDW5FfTIkQflIgi+7vCZg7ckl0DMTMDw
AAAECdlXQAGHlxwbjJmmSBLLqJs236KORWZcnbx/pLUVEhjNl/Nlw3Wy3MawNbkV9MiRB+
UiCL7u8JmDtySXQMxMwPAAAAGXRhcmFudHVsYS10ZXN0LWhvc3Qta2V5LUEBAgME
-----END OPENSSH PRIVATE KEY-----
";
pub const HOST_KEY_B: &str = "-----BEGIN OPENSSH PRIVATE KEY-----
b3BlbnNzaC1rZXktdjEAAAAABG5vbmUAAAAEbm9uZQAAAAAAAAABAAAAMwAAAAtzc2gtZW
QyNTUxOQAAACC8Qp7hF6gDizlecRcVxYKk1JHjcNEaZf69vMvw/rxF/gAAAKCOLcpZji3K
WQAAAAtzc2gtZWQyNTUxOQAAACC8Qp7hF6gDizlecRcVxYKk1JHjcNEaZf69vMvw/rxF/g
AAAEC899fS2ka2eFU3Buakf5hZI6V/UxxJal8wrIHKLfacEbxCnuEXqAOLOV5xFxXFgqTU
keNw0Rpl/r28y/D+vEX+AAAAGXRhcmFudHVsYS10ZXN0LWhvc3Qta2V5LUIBAgME
-----END OPENSSH PRIVATE KEY-----
";

/// `SHA256:...` of a host key, as the package carries it.
pub fn fingerprint(pem: &str) -> String {
    decode_secret_key(pem, None)
        .expect("test host key")
        .fingerprint(HashAlg::Sha256)
        .to_string()
}

// ---- the persona (the test SSH server) ------------------------------------------------------------

#[derive(Clone)]
pub struct PersonaSpec {
    pub host_key: &'static str,
    pub greeting: Vec<u8>,
    /// Echo what is typed (the relay test reads it back).
    pub echo: bool,
    /// Refuse the `pty-req` (the connection must fail).
    pub refuse_pty: bool,
    /// The persona takes this long to answer the password (the session is "opening" meanwhile).
    pub auth_delay: Duration,
}

impl Default for PersonaSpec {
    fn default() -> Self {
        Self {
            host_key: HOST_KEY_A,
            greeting: b"router> ".to_vec(),
            echo: true,
            refuse_pty: false,
            auth_delay: Duration::ZERO,
        }
    }
}

#[derive(Default)]
struct Spy {
    accepted: AtomicUsize,
    passwords: AtomicUsize,
    events: Mutex<Vec<String>>,
    input: Mutex<Vec<u8>>,
    wrong_users: AtomicBool,
}

type Live = Arc<Mutex<Option<(server::Handle, ChannelId)>>>;

pub struct Persona {
    pub addr: SocketAddr,
    spy: Arc<Spy>,
    live: Live,
    task: JoinHandle<()>,
}

impl Drop for Persona {
    fn drop(&mut self) {
        self.task.abort();
    }
}

struct Shell {
    spec: PersonaSpec,
    spy: Arc<Spy>,
    live: Live,
}

impl Shell {
    fn note(&self, event: impl Into<String>) {
        if let Ok(mut events) = self.spy.events.lock() {
            events.push(event.into());
        }
    }
}

impl Handler for Shell {
    type Error = russh::Error;

    async fn auth_password(&mut self, user: &str, password: &str) -> Result<Auth, Self::Error> {
        self.spy.passwords.fetch_add(1, Ordering::SeqCst);
        self.note("auth_password");
        if !self.spec.auth_delay.is_zero() {
            tokio::time::sleep(self.spec.auth_delay).await;
        }
        if user == USER && password == PASSWORD {
            Ok(Auth::Accept)
        } else {
            self.spy.wrong_users.store(true, Ordering::SeqCst);
            Ok(Auth::reject())
        }
    }

    async fn channel_open_session(
        &mut self,
        _channel: russh::Channel<Msg>,
        reply: server::ChannelOpenHandle,
        _session: &mut Session,
    ) -> Result<(), Self::Error> {
        self.note("channel_open_session");
        reply.accept().await;
        Ok(())
    }

    #[allow(clippy::too_many_arguments)]
    async fn pty_request(
        &mut self,
        channel: ChannelId,
        term: &str,
        col_width: u32,
        row_height: u32,
        _pix_width: u32,
        _pix_height: u32,
        _modes: &[(Pty, u32)],
        session: &mut Session,
    ) -> Result<(), Self::Error> {
        self.note(format!("pty-req {term} {col_width}x{row_height}"));
        if self.spec.refuse_pty {
            session.channel_failure(channel)?;
        } else {
            session.channel_success(channel)?;
        }
        Ok(())
    }

    async fn shell_request(
        &mut self,
        channel: ChannelId,
        session: &mut Session,
    ) -> Result<(), Self::Error> {
        self.note("shell");
        session.channel_success(channel)?;
        if let Ok(mut live) = self.live.lock() {
            *live = Some((session.handle(), channel));
        }
        if !self.spec.greeting.is_empty() {
            session.data(channel, self.spec.greeting.clone())?;
        }
        Ok(())
    }

    async fn exec_request(
        &mut self,
        channel: ChannelId,
        _data: &[u8],
        session: &mut Session,
    ) -> Result<(), Self::Error> {
        self.note("exec");
        session.channel_failure(channel)?;
        Ok(())
    }

    async fn subsystem_request(
        &mut self,
        channel: ChannelId,
        _name: &str,
        session: &mut Session,
    ) -> Result<(), Self::Error> {
        self.note("subsystem");
        session.channel_failure(channel)?;
        Ok(())
    }

    async fn env_request(
        &mut self,
        channel: ChannelId,
        _name: &str,
        _value: &str,
        session: &mut Session,
    ) -> Result<(), Self::Error> {
        self.note("env");
        session.channel_failure(channel)?;
        Ok(())
    }

    async fn x11_request(
        &mut self,
        channel: ChannelId,
        _single: bool,
        _protocol: &str,
        _cookie: &str,
        _screen: u32,
        session: &mut Session,
    ) -> Result<(), Self::Error> {
        self.note("x11");
        session.channel_failure(channel)?;
        Ok(())
    }

    async fn agent_request(
        &mut self,
        _channel: ChannelId,
        _session: &mut Session,
    ) -> Result<bool, Self::Error> {
        self.note("agent-forwarding");
        Ok(false)
    }

    async fn tcpip_forward(
        &mut self,
        _address: &str,
        _port: &mut u32,
        _session: &mut Session,
    ) -> Result<bool, Self::Error> {
        self.note("tcpip-forward");
        Ok(false)
    }

    #[allow(clippy::too_many_arguments)]
    async fn channel_open_direct_tcpip(
        &mut self,
        _channel: russh::Channel<Msg>,
        _host: &str,
        _port: u32,
        _originator: &str,
        _originator_port: u32,
        _reply: server::ChannelOpenHandle,
        _session: &mut Session,
    ) -> Result<(), Self::Error> {
        self.note("direct-tcpip");
        Ok(())
    }

    async fn window_change_request(
        &mut self,
        _channel: ChannelId,
        col_width: u32,
        row_height: u32,
        _pix_width: u32,
        _pix_height: u32,
        _session: &mut Session,
    ) -> Result<(), Self::Error> {
        self.note(format!("window-change {col_width}x{row_height}"));
        Ok(())
    }

    async fn data(
        &mut self,
        channel: ChannelId,
        data: &[u8],
        session: &mut Session,
    ) -> Result<(), Self::Error> {
        if let Ok(mut input) = self.spy.input.lock() {
            input.extend_from_slice(data);
        }
        if self.spec.echo {
            session.data(channel, data.to_vec())?;
        }
        Ok(())
    }

    async fn channel_close(
        &mut self,
        _channel: ChannelId,
        _session: &mut Session,
    ) -> Result<(), Self::Error> {
        self.note("channel_close");
        Ok(())
    }
}

impl Persona {
    pub async fn start(spec: PersonaSpec) -> Self {
        let key = decode_secret_key(spec.host_key, None).expect("test host key");
        let mut config = Config::default();
        config.keys.push(key);
        config.auth_rejection_time = Duration::from_millis(20);
        config.inactivity_timeout = None;
        let config = Arc::new(config);
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0")
            .await
            .expect("bind");
        let addr = listener.local_addr().expect("addr");
        let spy = Arc::new(Spy::default());
        let live: Live = Arc::new(Mutex::new(None));
        let task = {
            let (spy, live) = (Arc::clone(&spy), Arc::clone(&live));
            tokio::spawn(async move {
                loop {
                    let Ok((socket, _)) = listener.accept().await else {
                        return;
                    };
                    spy.accepted.fetch_add(1, Ordering::SeqCst);
                    let shell = Shell {
                        spec: spec.clone(),
                        spy: Arc::clone(&spy),
                        live: Arc::clone(&live),
                    };
                    let config = Arc::clone(&config);
                    tokio::spawn(async move {
                        if let Ok(session) = server::run_stream(config, socket, shell).await {
                            let _ = session.await;
                        }
                    });
                }
            })
        };
        Self {
            addr,
            spy,
            live,
            task,
        }
    }

    /// TCP connections the persona accepted: "0 sockets" is `accepted() == 0`.
    pub fn accepted(&self) -> usize {
        self.spy.accepted.load(Ordering::SeqCst)
    }

    /// How many times a password reached the persona.
    pub fn passwords(&self) -> usize {
        self.spy.passwords.load(Ordering::SeqCst)
    }

    pub fn events(&self) -> Vec<String> {
        self.spy
            .events
            .lock()
            .map(|e| e.clone())
            .unwrap_or_default()
    }

    pub fn input(&self) -> Vec<u8> {
        self.spy.input.lock().map(|e| e.clone()).unwrap_or_default()
    }

    /// The persona says something on the channel of the session.
    pub async fn say(&self, bytes: Vec<u8>) {
        let target = self.live.lock().ok().and_then(|live| live.clone());
        if let Some((handle, channel)) = target {
            let _ = handle.data(channel, bytes).await;
        }
    }

    /// The persona closes the channel.
    pub async fn close_channel(&self) {
        let target = self.live.lock().ok().and_then(|live| live.clone());
        if let Some((handle, channel)) = target {
            let _ = handle.close(channel).await;
        }
    }

    /// `total` bytes in frames of 8 KiB, as fast as the window allows (the credit test).
    pub fn flood(&self, total: usize) -> JoinHandle<usize> {
        let target = self.live.lock().ok().and_then(|live| live.clone());
        tokio::spawn(async move {
            let mut sent = 0;
            let Some((handle, channel)) = target else {
                return 0;
            };
            while sent < total {
                let size = 8 * 1024.min(total - sent);
                if handle.data(channel, vec![b'x'; size]).await.is_err() {
                    break;
                }
                sent += size;
            }
            sent
        })
    }
}

// ---- the clock --------------------------------------------------------------------------------------

/// A clock the tests move. `proven = false` is "no proven time" (DEC-036).
pub struct Clock {
    seconds: AtomicI64,
    /// The width of the interval the clock can prove: `[seconds, seconds + spread]` (0: an exact instant).
    spread: AtomicI64,
    proven: AtomicBool,
}

impl Clock {
    pub fn new(seconds: i64) -> Arc<Self> {
        Arc::new(Self {
            seconds: AtomicI64::new(seconds),
            spread: AtomicI64::new(0),
            proven: AtomicBool::new(true),
        })
    }

    pub fn set(&self, seconds: i64) {
        self.seconds.store(seconds, Ordering::SeqCst);
    }

    pub fn spread(&self, seconds: i64) {
        self.spread.store(seconds, Ordering::SeqCst);
    }

    pub fn prove(&self, proven: bool) {
        self.proven.store(proven, Ordering::SeqCst);
    }
}

pub fn trusted(earliest: i64, latest: i64) -> TrustedTime {
    let now = std::time::Instant::now();
    let evidence =
        TimeEvidence::authenticated_sample(earliest * 1_000, latest * 1_000, "boot-term", now)
            .expect("evidence");
    TrustedTimeGuard::new("boot-term")
        .expect("guard")
        .accept(Some(&evidence), now)
        .expect("trusted time")
}

impl TimeSource for Clock {
    fn now(&self) -> Option<TrustedTime> {
        self.proven.load(Ordering::SeqCst).then(|| {
            let seconds = self.seconds.load(Ordering::SeqCst);
            trusted(seconds, seconds + self.spread.load(Ordering::SeqCst))
        })
    }
}

// ---- the world: a store with a signed package and a vault -------------------------------------------

pub fn signer(seed: u8) -> Ed25519KeyPair {
    Ed25519KeyPair::from_seed_unchecked(&[seed; 32]).expect("signer")
}

pub fn public(seed: u8) -> [u8; 32] {
    signer(seed).public_key().as_ref().try_into().unwrap()
}

/// The id of the `index`-th asset of a package (the first is `ASSET`).
pub fn asset_name(index: usize) -> String {
    if index == 1 {
        ASSET.to_owned()
    } else {
        format!("asset-{index}")
    }
}

/// What the test SERVER puts in the package; everything can be changed to build the adverse case.
#[derive(Clone)]
pub struct PackageSpec {
    pub management_address: String,
    pub host_key: Option<String>,
    pub telnet_asset: bool,
    /// The credentials the package lists for COLLECTION and WRITING of the asset.
    pub writing: Vec<&'static str>,
    /// The READ-ONLY credentials of the terminal (field 24).
    pub reading: Vec<&'static str>,
    /// Credentials the package lists for COLLECTION of ANOTHER asset of the organization (`asset-2`, which is added):
    /// the disjunction of H1 is per organization.
    pub writing_elsewhere: Vec<&'static str>,
    pub read_expires: i64,
    /// The secret revision the package references for the READ-ONLY credentials (the vault's copy must be this one).
    pub read_revision: u64,
    pub empty: bool,
    /// More assets like the first one (`asset-2`, `asset-3`...), each with the same credentials and host key.
    pub extra_assets: usize,
}

impl PackageSpec {
    pub fn new(persona: Option<&Persona>) -> Self {
        let _ = persona;
        Self {
            management_address: "127.0.0.1".to_owned(),
            host_key: Some(fingerprint(HOST_KEY_A)),
            telnet_asset: false,
            writing: vec![WRITE_CREDENTIAL],
            reading: vec![READ_CREDENTIAL],
            writing_elsewhere: Vec::new(),
            read_expires: 0,
            read_revision: 1,
            empty: false,
            extra_assets: 0,
        }
    }

    fn body(&self, revision: u64) -> Vec<u8> {
        let reference = |asset: &str, id: &str, expires: i64| CredentialReference {
            asset_id: asset.to_owned(),
            credential_id: id.to_owned(),
            priority: 1,
            secret_revision: 1,
            expires_at_unix_seconds: expires,
        };
        let reading = |asset: &str, id: &str| CredentialReference {
            secret_revision: self.read_revision,
            ..reference(asset, id, self.read_expires)
        };
        let mut body = OperationPackageBody {
            agent_instance_id: AGENT.to_vec(),
            organization_id: ORG.as_bytes().to_vec(),
            package_revision: revision,
            binding_revision: 1,
            issued_at_unix_seconds: NOW - 10,
            valid_until_unix_seconds: NOW + 30 * 86_400,
            expiration_policy: ExpirationPolicy::AffectedOperations as i32,
            ..Default::default()
        };
        if !self.empty {
            let assets = 1 + self
                .extra_assets
                .max(usize::from(!self.writing_elsewhere.is_empty()));
            for index in 1..=assets {
                let asset = asset_name(index);
                if index == 2 {
                    body.credentials
                        .extend(self.writing_elsewhere.iter().map(|id| CredentialReference {
                            priority: 2,
                            ..reference(&asset, id, 0)
                        }));
                }
                body.assets.push(AssetAssignment {
                    asset_id: asset.clone(),
                    site_id: String::new(),
                    telnet_asset_enabled: self.telnet_asset,
                    management_address: self.management_address.clone(),
                    ..Default::default()
                });
                body.credentials
                    .extend(self.writing.iter().map(|id| reference(&asset, id, 0)));
                body.terminal_read_credentials
                    .extend(self.reading.iter().map(|id| reading(&asset, id)));
                body.host_keys
                    .extend(self.host_key.iter().map(|fingerprint| HostKeyEntry {
                        asset_id: asset.clone(),
                        algorithm: "ssh-ed25519".to_owned(),
                        fingerprint: fingerprint.clone(),
                        state: "approved".to_owned(),
                        revision: 1,
                    }));
            }
        }
        encode_body(&body)
    }

    pub fn sign(&self, revision: u64) -> OperationPackage {
        let body = self.body(revision);
        let signature = signer(1)
            .sign(&package_signing_input(&body))
            .as_ref()
            .to_vec();
        OperationPackage {
            body,
            signature,
            key_id: key_id_of(&public(1)).to_vec(),
        }
    }
}

pub struct World {
    pub dir: tempfile::TempDir,
    pub store: Arc<OrganizationStore>,
    pub credentials: Arc<CredentialSource>,
    pub clock: Arc<Clock>,
}

impl World {
    /// A store with the package installed and the read credential in the vault.
    pub async fn new(spec: &PackageSpec) -> Self {
        Self::with(Some(spec)).await
    }

    /// A store that never received a package (the vault is the same).
    pub async fn without_package() -> Self {
        Self::with(None).await
    }

    async fn with(spec: Option<&PackageSpec>) -> Self {
        let dir = tempfile::tempdir().expect("tempdir");
        let key = Zeroizing::new([0x31_u8; 32]);
        let organization = OrganizationId::new(ORG).expect("org");
        let store = Arc::new(
            OrganizationStore::open(dir.path(), organization.clone(), key.clone())
                .await
                .expect("store"),
        );
        let vault = LocalVault::open(dir.path(), organization, &key)
            .await
            .expect("vault");
        let plaintext = bundle_plaintext(
            "ssh_password",
            Some(USER),
            None,
            format!(r#"{{"password":"{PASSWORD}"}}"#).as_bytes(),
        )
        .expect("plaintext");
        vault
            .store(READ_CREDENTIAL, 1, NOW - 10, NOW + 30 * 86_400, &plaintext)
            .await
            .expect("store the credential");
        let credentials = Arc::new(
            CredentialSource::new(
                OrganizationVaultPolicy {
                    mode: VaultMode::LocalOnly,
                    expiration: ExpirationScope::AffectedOperations,
                },
                Some(vault),
                None,
            )
            .expect("source"),
        );
        let clock = Clock::new(NOW);
        let world = Self {
            dir,
            store,
            credentials,
            clock,
        };
        if let Some(spec) = spec {
            world.install(spec, 1).await;
        }
        world
    }

    /// The same file opened again (what a restart of the AGENT does).
    pub async fn reopen(&self) -> Arc<OrganizationStore> {
        Arc::new(
            OrganizationStore::open(
                self.dir.path(),
                OrganizationId::new(ORG).expect("org"),
                Zeroizing::new([0x31_u8; 32]),
            )
            .await
            .expect("reopen"),
        )
    }

    /// Installs a (new) package, signed with the key the AGENT trusts.
    pub async fn install(&self, spec: &PackageSpec, revision: u64) {
        let verifier = PackageVerifier::new(public(1), AGENT);
        let time = Clock::new(NOW);
        let (_, outcome) = accept(&self.store, &verifier, &spec.sign(revision), &*time).await;
        outcome.expect("the package installs");
    }

    pub fn org(&self) -> Org {
        Org {
            store: Arc::clone(&self.store),
            credentials: Arc::clone(&self.credentials),
        }
    }

    pub fn org_jobs(&self) -> OrgJobs {
        OrgJobs {
            store: Arc::clone(&self.store),
            credentials: Arc::clone(&self.credentials),
        }
    }
}

// ---- the SERVER of test: signs authorizations --------------------------------------------------------

pub fn session_id(n: u8) -> [u8; 16] {
    [n; 16]
}

/// A well formed authorization body for `port`, valid at `NOW`. Every field can be changed afterwards.
pub fn body(session: [u8; 16], port: u16) -> TerminalAuthorizationBody {
    static COUNTER: AtomicUsize = AtomicUsize::new(1);
    let mut id = [0_u8; 16];
    id[..8].copy_from_slice(&(COUNTER.fetch_add(1, Ordering::SeqCst) as u64).to_be_bytes());
    id[8..].copy_from_slice(&session[..8]);
    TerminalAuthorizationBody {
        id: id.to_vec(),
        session_id: session.to_vec(),
        organization_id: ORG.as_bytes().to_vec(),
        agent_instance_id: AGENT.to_vec(),
        asset_id: ASSET.to_owned(),
        user_id: "user-1".to_owned(),
        mode: TerminalMode::Read as i32,
        transport: TerminalTransport::Ssh as i32,
        host: "127.0.0.1".to_owned(),
        port: u32::from(port),
        credential_id: READ_CREDENTIAL.to_owned(),
        idle_seconds: 600,
        max_seconds: 3600,
        issued_at_unix_seconds: NOW - 5,
        not_before_unix_seconds: NOW - 5,
        valid_until_unix_seconds: NOW + 60,
    }
}

/// Signs `body` with the seed `seed` under `label` (a verifier that knows the right label accepts only the terminal's).
pub fn sign_with(
    body: &TerminalAuthorizationBody,
    seed: u8,
    label: &[u8],
) -> TerminalAuthorization {
    let bytes = encode_terminal_body(body);
    let mut input = Vec::new();
    input.extend_from_slice(label);
    input.extend_from_slice(&(bytes.len() as u32).to_be_bytes());
    input.extend_from_slice(&bytes);
    let signature = signer(seed).sign(&input).as_ref().to_vec();
    TerminalAuthorization {
        body: bytes,
        signature,
        key_id: key_id_of(&public(seed)).to_vec(),
    }
}

/// The authorization as the SERVER signs it.
pub fn sign(body: &TerminalAuthorizationBody) -> TerminalAuthorization {
    sign_with(body, 1, TERMINAL_LABEL)
}

pub fn open_of(
    session: [u8; 16],
    authorization: TerminalAuthorization,
    cols: u32,
    rows: u32,
) -> TerminalOpen {
    TerminalOpen {
        session_id: session.to_vec(),
        organization_id: ORG.as_bytes().to_vec(),
        authorization: Some(authorization),
        cols,
        rows,
    }
}

/// A well formed `TerminalOpen` of the session for the port.
pub fn open(session: [u8; 16], port: u16) -> TerminalOpen {
    open_of(session, sign(&body(session, port)), 80, 24)
}

// ---- the AGENT side ----------------------------------------------------------------------------------

pub fn gate(policy: TargetPolicy) -> Gate {
    Gate::new(
        TerminalVerifier::with_keys(&[public(1)], AGENT).expect("verifier"),
        policy,
    )
}

pub fn fast_limits() -> Limits {
    Limits {
        connect_timeout: Duration::from_secs(3),
        auth_timeout: Duration::from_secs(3),
        credit_delay: Duration::from_millis(20),
        ..Limits::default()
    }
}

pub fn terminal(world: &World, limits: Limits, log: Logger) -> Terminal {
    Terminal::new(
        TerminalConfig {
            gate: gate(TargetPolicy::lab_loopback()),
            limits,
            standby: Duration::ZERO,
        },
        vec![world.org()],
        world.clock.clone(),
        log,
    )
}

/// What the AGENT sent back through the flow.
pub struct Flow {
    pub rx: mpsc::Receiver<tarantula_agent::protocol::AgentFrame>,
    /// Every byte of every frame the AGENT sent, as it goes on the wire (the sweep of secrets reads it).
    pub wire: Vec<u8>,
}

impl Flow {
    pub async fn next(&mut self, wait: Duration) -> Option<agent_frame::Body> {
        let frame = tokio::time::timeout(wait, self.rx.recv())
            .await
            .ok()
            .flatten()?;
        prost::Message::encode(&frame, &mut self.wire).ok()?;
        frame.body
    }

    /// The next `TerminalOpenResult` (the output of sessions already open, say the greeting, is skipped).
    pub async fn open_result(&mut self, wait: Duration) -> Option<(bool, String)> {
        loop {
            if let Body::TerminalOpenResult(result) = self.next(wait).await? {
                return Some((result.ok, result.code));
            }
        }
    }

    /// Everything that arrives until `wait` passes with silence (data concatenated, window credit summed, the close).
    pub async fn drain(&mut self, wait: Duration) -> Drained {
        let mut out = Drained::default();
        while let Some(body) = self.next(wait).await {
            match body {
                Body::TerminalData(data) => out.data.extend_from_slice(&data.data),
                Body::TerminalWindow(window) => out.credit += u64::from(window.credit_bytes),
                Body::TerminalClose(close) => out.close = Some(close.reason),
                Body::TerminalOpenResult(result) => out.open = Some((result.ok, result.code)),
                other => out.others.push(format!("{other:?}")),
            }
        }
        out
    }
}

#[derive(Default)]
pub struct Drained {
    pub data: Vec<u8>,
    pub credit: u64,
    pub close: Option<String>,
    pub open: Option<(bool, String)>,
    pub others: Vec<String>,
}

/// A flow: the sender the hub uses and the receiver the test reads.
pub fn flow() -> (mpsc::Sender<tarantula_agent::protocol::AgentFrame>, Flow) {
    let (tx, rx) = mpsc::channel(64);
    (
        tx,
        Flow {
            rx,
            wire: Vec::new(),
        },
    )
}
