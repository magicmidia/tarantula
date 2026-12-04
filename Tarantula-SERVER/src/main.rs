use std::{env, error::Error, net::SocketAddr, process};

use sqlx::{PgPool, postgres::PgPoolOptions};
use tarantula_server::http::{AppState, router};
use tokio::net::TcpListener;

// Migrations are embedded in the SERVER binary and applied only by the explicit command;
// the release artifact must include the complete ordered migration set.
static MIGRATOR: sqlx::migrate::Migrator = sqlx::migrate!("./migrations");

/// Artifacts the S3 drain tries per round (03-T18); a round that sends this many without failure repeats
/// at once, a smaller one waits a minute.
const S3_DRAIN_BATCH: usize = 50;

#[cfg(windows)]
mod winservice;

/// Parada pedida pelo SCM (servico do Windows); `shutdown_signal` a espera junto do Ctrl+C.
#[cfg(windows)]
static SERVICE_STOP: tokio::sync::Notify = tokio::sync::Notify::const_new();

fn main() {
    // OND-07: `service <verbo>` e `serve --service` so existem no Windows; no Linux o systemd faz o papel.
    #[cfg(windows)]
    if let Some(code) = winservice::dispatch(&mut env::args_os().skip(1).collect()) {
        process::exit(i32::from(code));
    }
    process::exit(block_on_run());
}

/// Roda o comando da linha de comando ate o fim; devolve o codigo de saida do processo.
fn block_on_run() -> i32 {
    let runtime = match tokio::runtime::Builder::new_multi_thread()
        .enable_all()
        .build()
    {
        Ok(runtime) => runtime,
        Err(error) => {
            eprintln!("Tarantula SERVER stopped: {error}");
            return 1;
        }
    };
    match runtime.block_on(run()) {
        Ok(()) => 0,
        Err(error) => {
            eprintln!("Tarantula SERVER stopped: {error}");
            1
        }
    }
}

async fn run() -> Result<(), Box<dyn Error>> {
    match env::args().nth(1).as_deref() {
        // `migrate` sem argumento aplica; o único argumento aceito é `status` (somente leitura) e
        // qualquer outro é recusado com 2, sem aplicar nada (06-T6).
        Some("migrate") => {
            let args: Vec<String> = env::args().skip(2).collect();
            if args.is_empty() {
                migrate().await
            } else if args.first().map(String::as_str) == Some("plan") {
                process::exit(tarantula_server::maintenance::run_plan(&MIGRATOR, &args[1..]).await)
            } else {
                process::exit(tarantula_server::doctor::run("migrate", &args, &MIGRATOR).await)
            }
        }
        Some(command @ ("doctor" | "config")) => {
            let args: Vec<String> = env::args().skip(2).collect();
            process::exit(tarantula_server::doctor::run(command, &args, &MIGRATOR).await)
        }
        // 07-T5: coordinated backup and restore (docs/arquitetura/ond07/07-T5-backup-restauracao.md).
        Some("backup") => {
            let args: Vec<String> = env::args().skip(2).collect();
            process::exit(tarantula_server::backup::run(&args, &MIGRATOR).await)
        }
        Some("maintenance") => {
            let args: Vec<String> = env::args().skip(2).collect();
            process::exit(tarantula_server::maintenance::run_command(&args).await)
        }
        Some("bootstrap") => bootstrap().await,
        Some("recover-account") => recover_account().await,
        Some("recover-with-material") => recover_with_material().await,
        Some("rotate-recovery-material") => rotate_recovery_material().await,
        // 07-T19 (DEC-139): `user set-mfa --login <login> --on|--off`.
        Some("user") => {
            let args: Vec<String> = env::args().skip(2).collect();
            process::exit(tarantula_server::user_console::run_command(&args).await)
        }
        // B6: `keys rotate --key <totp|credential|artifact|pki|recording> [--dry-run]` (docs/operacao/runbooks.md).
        Some("keys") => {
            let args: Vec<String> = env::args().skip(2).collect();
            process::exit(tarantula_server::key_rotation::run(&args).await)
        }
        Some("pki") => {
            let args: Vec<String> = env::args().skip(2).collect();
            tarantula_server::pki::cli::run(&args).await
        }
        Some("models") => {
            let args: Vec<String> = env::args().skip(2).collect();
            tarantula_server::models::cli::run(&args).await
        }
        Some("collections") => {
            let args: Vec<String> = env::args().skip(2).collect();
            tarantula_server::collections_cli::run(&args).await
        }
        Some("serve") => serve().await,
        _ => {
            eprintln!(
                "Usage: tarantula-server <migrate|doctor|config|backup|maintenance|bootstrap|recover-account|recover-with-material|rotate-recovery-material|user|keys|pki|models|collections|serve>"
            );
            process::exit(2);
        }
    }
}

async fn migrate() -> Result<(), Box<dyn Error>> {
    // Fixed codes, the same vocabulary as `migrate status` (06-T6): the text of the library can carry the address and
    // the user of the database, and this is the command that holds the credential of the owner.
    let url = env::var("TARANTULA_MIGRATION_DATABASE_URL")
        .map_err(|_| "migration_database_url_missing")?;
    let database = PgPoolOptions::new()
        .max_connections(1)
        .connect(&url)
        .await
        .map_err(|_| "connection_failed")?;
    MIGRATOR
        .run(&database)
        .await
        .map_err(|error| tarantula_server::doctor::migrate_error_code(&error))?;
    println!("Tarantula SERVER migrations are up to date.");
    Ok(())
}

async fn serve() -> Result<(), Box<dyn Error>> {
    // Configuration errors (e.g. both PKI modes) fail before any connection is opened.
    let agent_tls = tarantula_server::pki::config::resolve_agent_tls(|name| env::var(name).ok())?;
    // 07-T8b: the scale limits come from the environment, also before the first connection (a wrong one stops the start).
    let limits = tarantula_server::scale_limits::ScaleLimits::from_env()?;
    let database = tarantula_server::runtime_guard::connect_runtime_pool(
        &env::var("TARANTULA_DATABASE_URL")?,
        limits.pool_max,
        limits.acquire_timeout,
    )
    .await?;
    // 07-T6: the maintenance mode and the minimum AGENT version survive a restart in the middle of an upgrade. Without
    // reading them the SERVER does not start (never "no maintenance" for not having been able to tell).
    tarantula_server::maintenance::load(&database)
        .await
        .map_err(|_| "the maintenance state could not be read (is the database migrated?)")?;
    // Restore fence (07-T5, migration 0510): a database restored from a backup package is `held` until a global
    // administrator reconciles it (`backup reconcile`) and the SERVER is restarted. Held, the SERVER serves the
    // administrative API only: no AGENT channel (nothing is handed out or received), no broker, no background worker.
    // The state cannot be read (database not migrated): the SERVER does not start.
    let components = tarantula_server::restore_hold::read(&database)
        .await?
        .components();
    if !components.agent_channel {
        eprintln!(
            "This database was restored from a backup and is HELD: the AGENT channel, the broker and the background workers stay off. Reconcile it with `tarantula-server backup reconcile` or, as a global administrator, with `tarantula restore-hold release` (POST /api/v1/restore-hold/release), and restart."
        );
    }
    let agent_tls = if components.agent_channel {
        agent_tls
    } else {
        None
    };
    let totp_key = tarantula_server::bootstrap::load_encryption_key()?;
    // A key that is not the one the installation registered (e.g. the old one after `keys rotate --key totp`) stops the start.
    tarantula_server::credentials::verify_totp_key(&database, &totp_key).await?;
    let bind: SocketAddr = env::var("TARANTULA_SERVER_BIND")
        .unwrap_or_else(|_| "127.0.0.1:8080".to_owned())
        .parse()?;
    if !bind.ip().is_loopback() {
        return Err(
            "SERVER currently accepts loopback only; expose it through a TLS reverse proxy".into(),
        );
    }

    // Remote terminal, read-only v1 (05-FIA; docs/arquitetura/ond05/05-FIA-fiacao-terminal.md). Only the settings here,
    // which can stop the start (a recording key that is set and unusable is an error, never "recording off"). The
    // sessions that lost their relay with the previous process are closed LATER, once every check and the bind passed
    // (see `close_orphans` below): a start that is still refused must not close the sessions of another process.
    let terminal = tarantula_server::terminal_api::TerminalState::from_env().map_err(|_| {
        "TARANTULA_RECORDING_KEY must be 64 hexadecimal characters (and not all zeros), or be absent to keep the recording off"
    })?;

    // `/metrics` (07-T7): its own loopback listener and token, apart from the public API. Both variables or none; a
    // wrong pair stops the start (fail closed), and the bind comes before the service accepts anything.
    let metrics_config =
        tarantula_server::metrics::MetricsConfig::from_lookup(|name| env::var(name).ok())?;
    let metrics_listener = match &metrics_config {
        Some(config) => Some(TcpListener::bind(config.bind).await?),
        None => None,
    };
    let observability = std::sync::Arc::new(tarantula_server::metrics::Observability::stderr());
    let listener = TcpListener::bind(bind).await?;
    let pki_mode = agent_tls
        .as_ref()
        .map_or(tarantula_server::pki::PkiMode::External, |tls| tls.mode);
    // Credential secrets (03-T9): a key that is set and invalid, or equal to another key of the
    // installation, stops the service; an absent key only disables storing secrets.
    let credential_key = tarantula_server::bootstrap::load_credential_key()?;
    // Wired by DEC-135 (07-T16): `with_write_authority` (the signer of the terminal and write authorizations, and the rule
    // `changes::writable_by_model`) just after the package-signing key is checked, below. NOT wired: `connect_info` (M-3: only
    // the global cap of 64 unauthenticated WebSockets). The WebSocket route is always compiled (07-T17: `axum/ws`; the feature
    // `terminal-ws` was removed). Its `Origin` is checked against the public URL of the INSTANCE in the database
    // (`instance_settings.public_url`), not against `TARANTULA_PUBLIC_URL` (that one only builds notification links).
    let mut http_state = AppState::with_totp_key(database.clone(), totp_key)
        .with_terminal(terminal)
        .with_observability(std::sync::Arc::clone(&observability))
        .with_agent_channel_held(!components.agent_channel);
    if let Some(key) = credential_key {
        let others = [
            Some(totp_key),
            tarantula_server::bootstrap::load_artifact_key().ok(),
            tarantula_server::bootstrap::load_pki_key().ok(),
        ];
        if !tarantula_server::bootstrap::credential_key_is_independent(&key, &others) {
            return Err(
                "TARANTULA_CREDENTIAL_KEY must be independent from TARANTULA_TOTP_KEY, TARANTULA_ARTIFACT_KEY and TARANTULA_PKI_KEY"
                    .into(),
            );
        }
        match tarantula_server::credential_profiles::verify_credential_key(&database, &key).await {
            Ok(()) => {}
            Err(tarantula_server::credential_profiles::KeyCheckError::Mismatch) => {
                return Err(
                    "TARANTULA_CREDENTIAL_KEY does not match the key this installation registered at its first start; refusing to start (restore the original key: secrets sealed with it cannot be opened with another)"
                        .into(),
                );
            }
            Err(tarantula_server::credential_profiles::KeyCheckError::Unavailable) => {
                return Err(
                    "could not verify TARANTULA_CREDENTIAL_KEY against the database".into(),
                );
            }
        }
        http_state = http_state
            .with_credential_key(&key)
            .map_err(|_| "TARANTULA_CREDENTIAL_KEY could not be used")?;
    } else {
        eprintln!(
            "Credential storage is disabled: set TARANTULA_CREDENTIAL_KEY (64 hex characters) to enable it."
        );
    }
    // Credential delivery to AGENTs (03-T10): needs the credential key (to open the secrets) and the
    // dedicated Ed25519 package-signing key, independent from every other key. Either absent only
    // turns delivery off (the AGENT gets "unavailable"); present and invalid stops the service.
    // The same signing key also signs the operation packages (02-T13; each under its own domain
    // label): it only needs to be independent, not to come with the credential key.
    let package_seed = tarantula_server::credential_delivery::PackageSigner::seed_from_env()?;
    if let Some(seed) = &package_seed {
        let others = [
            Some(totp_key),
            credential_key,
            tarantula_server::bootstrap::load_artifact_key().ok(),
            tarantula_server::bootstrap::load_pki_key().ok(),
        ];
        if !tarantula_server::bootstrap::credential_key_is_independent(seed, &others) {
            return Err("TARANTULA_PACKAGE_SIGNING_KEY must be independent from TARANTULA_TOTP_KEY, TARANTULA_CREDENTIAL_KEY, TARANTULA_ARTIFACT_KEY and TARANTULA_PKI_KEY".into());
        }
    }
    // The master key of the terminal recordings (05-FIA) is dedicated too (B6): it must not repeat any other key.
    // `terminal` was built above (a set-and-invalid value already stopped the start); `RecordingKey::from_env` reads it again.
    if let Ok(Some(recording)) = tarantula_server::terminal_recording::RecordingKey::from_env() {
        let others = [
            Some(totp_key),
            credential_key,
            tarantula_server::bootstrap::load_artifact_key().ok(),
            tarantula_server::bootstrap::load_pki_key().ok(),
            package_seed.as_deref().copied(),
        ];
        if !recording.is_independent_of(&others) {
            return Err("TARANTULA_RECORDING_KEY must be independent from TARANTULA_TOTP_KEY, TARANTULA_CREDENTIAL_KEY, TARANTULA_ARTIFACT_KEY, TARANTULA_PKI_KEY and TARANTULA_PACKAGE_SIGNING_KEY".into());
        }
    }
    // Writing to equipment (DEC-135; 07-T16): the terminal session and the confirmation of a change need the signer. Both come
    // from the key above; without it `POST .../terminal-sessions` answers 503 `terminal_unavailable` and no change is
    // writable (nothing is accepted that the SERVER could not authorize). A key that is set and unusable stopped the start.
    http_state = match &package_seed {
        Some(seed) => http_state
            .with_write_authority(seed)
            .map_err(|_| "TARANTULA_PACKAGE_SIGNING_KEY could not be used")?,
        None => {
            eprintln!(
                "Remote terminal and writing changes to equipment are disabled: set TARANTULA_PACKAGE_SIGNING_KEY (64 hex characters)."
            );
            http_state
        }
    };
    let credential_delivery = match (credential_key, &package_seed) {
        (Some(key), Some(seed)) => {
            let vault = tarantula_server::credential_profiles::CredentialVault::new(&key)
                .map_err(|_| "TARANTULA_CREDENTIAL_KEY could not be used")?;
            let signer = tarantula_server::credential_delivery::PackageSigner::from_seed(seed)
                .map_err(|_| "TARANTULA_PACKAGE_SIGNING_KEY could not be used")?;
            Some(std::sync::Arc::new(
                tarantula_server::credential_delivery::CredentialDelivery::new(vault, signer),
            ))
        }
        _ => {
            eprintln!(
                "Credential delivery to agents is disabled: set TARANTULA_CREDENTIAL_KEY and TARANTULA_PACKAGE_SIGNING_KEY (64 hex characters each)."
            );
            None
        }
    };
    // The dispatch of collection jobs (03-T13) needs the signed package: an AGENT only receives assets
    // of the package it verified, so without the key the SERVER does not negotiate protocol 1.4.
    let operation_packages = match &package_seed {
        Some(seed) => Some(std::sync::Arc::new(
            tarantula_server::operation_package::OperationPackages::new(
                tarantula_server::credential_delivery::PackageSigner::from_seed(seed)
                    .map_err(|_| "TARANTULA_PACKAGE_SIGNING_KEY could not be used")?,
            )
            .with_validity_from_env()?
            .with_dispatch(tarantula_server::dispatch::DispatchConfig::default()),
        )),
        None => {
            eprintln!(
                "Signed operation packages are disabled: set TARANTULA_PACKAGE_SIGNING_KEY (64 hex characters); agents then receive their status schedules without a signature."
            );
            None
        }
    };
    // Message bus (03-T2): TARANTULA_NATS_URL present and invalid stops the service; absent, the
    // SERVER runs with messaging "unavailable" and accepted work stays pending (DEC-071). The
    // client connects in the background, so a broker that is down at start does not block it.
    let messaging_health = tarantula_server::bus::Health::default();
    let bus = match tarantula_server::bus::BusConfig::from_env()? {
        Some(_) if !components.broker => None,
        None => {
            eprintln!(
                "Messaging is disabled: set TARANTULA_NATS_URL to enable the NATS publisher."
            );
            None
        }
        Some(config) => Some(
            tarantula_server::bus::Bus::connect(&config, messaging_health.clone())
                .await
                .map_err(|_| "could not set up the NATS client (check TARANTULA_NATS_CA_FILE)")?,
        ),
    };
    let mut http_state = http_state
        .with_messaging(messaging_health.clone())
        .with_pki_mode(pki_mode)
        .with_password_blocklist(
            tarantula_server::blocked_passwords::SignedPasswordBlocklist::from_env().map_err(
                |_| "signed password blocklist is required to serve account provisioning",
            )?,
        );

    // The notifications (04-T9): the relay of the installation comes from the environment (an invalid
    // setting stops the service); the vault opens the token of a webhook channel and exists only with the
    // credential key. The worker and the consumers below start with the service.
    let notification_relay =
        tarantula_server::notifications::relay_from_environment(|name| env::var(name).ok())?;
    let notifier_vault = match credential_key {
        Some(key) => Some(std::sync::Arc::new(
            tarantula_server::credential_profiles::CredentialVault::new(&key)
                .map_err(|_| "TARANTULA_CREDENTIAL_KEY could not be used")?,
        )),
        None => None,
    };
    let notifier = std::sync::Arc::new(tarantula_server::notifications::Notifier::new(
        database.clone(),
        notifier_vault,
        tarantula_server::notifications::NotifierOptions::production(
            notification_relay,
            env::var("TARANTULA_PUBLIC_URL").ok(),
        ),
    ));
    // Held: the API is up so that an administrator can look, but nothing leaves the installation. Without the sender the
    // test of a channel answers `notifications_unavailable` instead of reaching a webhook or a relay (07-T5, D4).
    if components.workers {
        http_state = http_state.with_notifier(std::sync::Arc::clone(&notifier));
    }

    // Retention (03-T16) needs the artifact storage, which exists only with the AGENT channel.
    let mut retention = None;
    // The optional S3 backend of the artifacts (03-T18): its drain is the only thing that sends to S3.
    let mut s3_drain = None;
    // The Git export (03-T17) reads the same storage; without `git` in the PATH it stays visible as
    // unavailable and never blocks the central backup.
    let mut git_export = None;
    let grpc_task = match &agent_tls {
        None => {
            eprintln!(
                "Agent gRPC is disabled: configure server certificate, private key, and client CA to enable mTLS."
            );
            None
        }
        Some(tls) => {
            let artifact_key = tarantula_server::bootstrap::load_artifact_key()?;
            if artifact_key == totp_key {
                return Err(
                    "TARANTULA_ARTIFACT_KEY must be independent from TARANTULA_TOTP_KEY".into(),
                );
            }
            let artifact_root =
                env::var("TARANTULA_ARTIFACT_DIR").unwrap_or_else(|_| "data/artifacts".to_owned());
            // 03-T11: artefatos de configuracao (local por padrao, DEC-044) numa subpasta da mesma raiz.
            let local = std::sync::Arc::new(tarantula_server::artifact_store::LocalBackend::open(
                std::path::Path::new(&artifact_root).join("config"),
                &artifact_key,
            )?);
            // 03-T18: o S3 e opcional (sem TARANTULA_ARTIFACT_S3_* nada muda), mas uma configuracao S3
            // errada, ou o S3 ja usado e agora desligado, ABORTA a subida: nunca vira "so local" em silencio.
            let s3_pending = std::path::Path::new(&artifact_root).join("config-s3-pending");
            let s3_config = tarantula_server::artifact_s3::config_for_boot(
                |name| env::var(name).ok(),
                &s3_pending,
            )
            .map_err(|reason| -> Box<dyn Error> { reason.into() })?;
            let config_artifacts: std::sync::Arc<
                dyn tarantula_server::artifact_store::ArtifactBackend,
            > = match s3_config {
                None => local,
                Some(config) => {
                    let backend = std::sync::Arc::new(
                        tarantula_server::artifact_s3::S3Backend::open(
                            config,
                            local,
                            &artifact_key,
                            &s3_pending,
                        )
                        .map_err(|reason| -> Box<dyn Error> { reason.into() })?,
                    );
                    s3_drain = Some(std::sync::Arc::clone(&backend));
                    backend
                }
            };
            let artifacts = std::sync::Arc::new(tarantula_server::artifacts::ArtifactStore::new(
                artifact_root,
                &artifact_key,
            )?);
            // 03-T12: a leitura do conteudo de uma versao (HTTP) abre o mesmo armazenamento.
            http_state = http_state.with_artifact_backend(std::sync::Arc::clone(&config_artifacts));
            retention = Some((
                std::sync::Arc::clone(&config_artifacts),
                tarantula_server::retention::SchedulerOptions::from_env()?,
            ));
            let git_vault = match credential_key {
                Some(key) => Some(std::sync::Arc::new(
                    tarantula_server::credential_profiles::CredentialVault::new(&key)
                        .map_err(|_| "TARANTULA_CREDENTIAL_KEY could not be used")?,
                )),
                None => None,
            };
            let exporter = std::sync::Arc::new(
                tarantula_server::git_export::GitExporter::new(
                    database.clone(),
                    std::sync::Arc::clone(&config_artifacts),
                    git_vault,
                    tarantula_server::git_export::ExporterOptions {
                        work_root: env::var("TARANTULA_GIT_EXPORT_DIR")
                            .unwrap_or_else(|_| "data/git-export".to_owned())
                            .into(),
                        allowed_hosts: tarantula_server::git_export::parse_allowed_hosts(
                            env::var("TARANTULA_GIT_EXPORT_ALLOWED_HOSTS")
                                .ok()
                                .as_deref(),
                        )?,
                        ..tarantula_server::git_export::ExporterOptions::default()
                    },
                )
                .map_err(|reason| -> Box<dyn Error> { reason.into() })?,
            );
            if !exporter.git_available() {
                eprintln!(
                    "Git export is unavailable: no `git` was found in the PATH (destinations show git_unavailable; the central backup is not affected)."
                );
            }
            http_state = http_state.with_git_exporter(std::sync::Arc::clone(&exporter));
            git_export = Some((
                exporter,
                tarantula_server::git_export::parse_interval(
                    env::var("TARANTULA_GIT_EXPORT_INTERVAL_SECONDS")
                        .ok()
                        .as_deref(),
                )?,
            ));
            let grpc_bind: SocketAddr = env::var("TARANTULA_AGENT_BIND")
                .unwrap_or_else(|_| "127.0.0.1:7443".to_owned())
                .parse()?;
            Some((
                database.clone(),
                std::sync::Arc::clone(&artifacts),
                grpc_bind,
                tls.certificate.clone(),
                tls.private_key.clone(),
                tls.client_ca.clone(),
                tarantula_server::artifact_service::ArtifactUploads {
                    backend: config_artifacts,
                    config: tarantula_server::artifact_service::ArtifactConfig::from_env()?,
                },
            ))
        }
    };
    // Modo managed (02-T9): a intermediaria selada e o listener de enrollment. A chave da PKI e
    // independente de TOTP e de artefatos (DEC-082); a chave da raiz nunca e lida aqui.
    let enroll_task = match agent_tls.as_ref().and_then(|tls| tls.managed.as_ref()) {
        None => None,
        Some(managed) => {
            let pki_key = tarantula_server::bootstrap::load_pki_key()?;
            if pki_key == totp_key || pki_key == tarantula_server::bootstrap::load_artifact_key()? {
                return Err(
                    "TARANTULA_PKI_KEY must be independent from TARANTULA_TOTP_KEY and TARANTULA_ARTIFACT_KEY"
                        .into(),
                );
            }
            let authority = std::sync::Arc::new(tarantula_server::pki::PkiAuthority::load(
                &managed.dir,
                &pki_key,
                managed.leaf_validity_seconds,
            )?);
            // Intermediaria vencida: o servico nao sobe (nenhuma folha seria emitida). Perto do
            // fim: aviso claro no log. A rotacao em si (diretorio novo) ainda e manual.
            if let Some(warning) = authority.startup_check(tarantula_server::pki::cli::unix_now())?
            {
                eprintln!("{warning}");
            }
            let tls = agent_tls.as_ref().ok_or("agent TLS is not configured")?;
            let enroll_bind: SocketAddr = managed.enroll_bind.parse()?;
            Some((
                authority,
                enroll_bind,
                tls.certificate.clone(),
                tls.private_key.clone(),
            ))
        }
    };
    let renewal_window_seconds = agent_tls
        .as_ref()
        .and_then(|tls| tls.managed.as_ref())
        .map_or(
            tarantula_server::agent_lifecycle::DEFAULT_RENEWAL_WINDOW_SECONDS,
            |managed| managed.renewal_window_seconds,
        );
    // One process owns the relay of the terminal (05-T7, Pergunta 13; 05-FIA2 M1). Only now, after every check and the
    // bind: take the lock of the relay (a second SERVER on the same database is refused, never allowed to close the
    // live sessions of the first), then close the sessions that lost their relay with the previous process
    // (`server_restart`, audited), before anything accepts a connection. The lock lives with the process.
    let _relay_lock = tarantula_server::terminal_api::RelayLock::acquire(&database)
        .await
        .map_err(|error| match error {
            tarantula_server::terminal_api::RelayLockError::Held => {
                "another SERVER process already owns the terminal relay on this database; stop it first"
            }
            tarantula_server::terminal_api::RelayLockError::Database(_) => {
                "the lock of the terminal relay could not be taken (is the database reachable?)"
            }
        })?;
    tarantula_server::terminal_api::close_orphans(&database)
        .await
        .map_err(|_| "the terminal sessions of the previous run could not be closed (is the database migrated?)")?;
    println!("Tarantula SERVER listening on {bind}");
    let (shutdown_tx, _) = tokio::sync::watch::channel(false);
    let mut tasks = tokio::task::JoinSet::new();
    // The lock of the relay lives on an idle connection that a NAT or a timeout can drop without the process noticing
    // (05-FIA3 B-a): a beat checks it, and a lost connection stops the SERVER in order (fail closed). `_relay_lock` above
    // keeps the connection until the end of the process, even while the servers drain.
    let (relay_lock, relay_stop) = (_relay_lock.clone(), shutdown_tx.subscribe());
    tasks.spawn(async move {
        relay_lock
            .keep_alive(tarantula_server::terminal_api::RELAY_LOCK_BEAT, relay_stop)
            .await
    });
    let http_shutdown = shutdown_tx.subscribe();
    tasks.spawn(async move {
        axum::serve(listener, router(http_state))
            .with_graceful_shutdown(wait_for_shutdown(http_shutdown))
            .await
            .map_err(|error| error.to_string())
    });
    if let (Some(config), Some(metrics_listener)) = (metrics_config, metrics_listener) {
        let router = tarantula_server::metrics::scrape_router(
            config.auth,
            std::sync::Arc::clone(&observability),
            messaging_health,
        );
        let metrics_shutdown = shutdown_tx.subscribe();
        tasks.spawn(async move {
            axum::serve(metrics_listener, router)
                .with_graceful_shutdown(wait_for_shutdown(metrics_shutdown))
                .await
                .map_err(|error| error.to_string())
        });
    }
    // 07-T6: the emergency exit (`maintenance off`) is another process; the state in memory follows the database.
    let (reload_pool, reload_stop) = (database.clone(), shutdown_tx.subscribe());
    tasks.spawn(async move {
        tarantula_server::maintenance::run_reload(
            reload_pool,
            tarantula_server::maintenance::RELOAD_EVERY,
            reload_stop,
        )
        .await;
        Ok(())
    });
    // Backend of the configuration artifacts, shared by the retention scheduler and the policy
    // evaluation (04-T3); both exist only when the AGENT channel (and so the artifact key) is set up.
    let evaluation_backend = retention
        .as_ref()
        .map(|(backend, _)| std::sync::Arc::clone(backend));
    if let Some(bus) = bus {
        // The inbox consumers (03-T2 outbox): each one has its own durable name and its own
        // transactional inbox, so a redelivered message produces no second effect.
        if let Some(backend) = evaluation_backend.clone() {
            let (pool, bus, stop) = (
                database.clone(),
                std::sync::Arc::clone(&bus),
                shutdown_tx.subscribe(),
            );
            tasks.spawn(async move {
                tarantula_server::outbox::run_consumer(
                    pool,
                    bus,
                    tarantula_server::evaluation::CONSUMER,
                    tarantula_server::evaluation::EvaluationConsumer { backend },
                    tarantula_server::outbox::ConsumerOptions::default(),
                    stop,
                )
                .await
                .map_err(str::to_owned)
            });
        }
        for (name, notification_pool, notification_bus, notification_stop) in [
            (
                tarantula_server::notifications::CONSUMER,
                database.clone(),
                std::sync::Arc::clone(&bus),
                shutdown_tx.subscribe(),
            ),
            (
                tarantula_server::notifications_inapp::CONSUMER,
                database.clone(),
                std::sync::Arc::clone(&bus),
                shutdown_tx.subscribe(),
            ),
        ] {
            tasks.spawn(async move {
                let options = tarantula_server::outbox::ConsumerOptions::default();
                if name == tarantula_server::notifications::CONSUMER {
                    tarantula_server::outbox::run_consumer(
                        notification_pool,
                        notification_bus,
                        name,
                        tarantula_server::notifications::NotificationConsumer,
                        options,
                        notification_stop,
                    )
                    .await
                } else {
                    tarantula_server::outbox::run_consumer(
                        notification_pool,
                        notification_bus,
                        name,
                        tarantula_server::notifications_inapp::UserNotificationConsumer,
                        options,
                        notification_stop,
                    )
                    .await
                }
                .map_err(str::to_owned)
            });
        }
        let (alerts_pool, alerts_bus, alerts_stop) = (
            database.clone(),
            std::sync::Arc::clone(&bus),
            shutdown_tx.subscribe(),
        );
        tasks.spawn(async move {
            tarantula_server::outbox::run_consumer(
                alerts_pool,
                alerts_bus,
                tarantula_server::alerts::CONSUMER,
                tarantula_server::alerts::AlertConsumer,
                tarantula_server::outbox::ConsumerOptions::default(),
                alerts_stop,
            )
            .await
            .map_err(str::to_owned)
        });
        let publisher = tarantula_server::outbox::Publisher::new(
            database.clone(),
            bus,
            tarantula_server::outbox::PublisherOptions::default(),
        );
        let publisher_shutdown = shutdown_tx.subscribe();
        tasks.spawn(async move {
            publisher.run(publisher_shutdown).await;
            Ok(())
        });
    }
    // Worker of the policy evaluation (runs, expired exceptions, daily roll-up) and sweeper of the alerts
    // (the sources that have no event); neither needs the broker.
    if let Some(backend) = evaluation_backend {
        // Worker of the simulations of a policy draft (04-T4): no effect on the canonical tables.
        let (sim_pool, sim_backend, sim_stop) = (
            database.clone(),
            std::sync::Arc::clone(&backend),
            shutdown_tx.subscribe(),
        );
        tasks.spawn(async move {
            tarantula_server::policy_simulation::run_worker(
                sim_pool,
                sim_backend,
                tarantula_server::policy_simulation::Options::default(),
                std::time::Duration::from_secs(5),
                sim_stop,
            )
            .await;
            Ok(())
        });
        let (pool, stop) = (database.clone(), shutdown_tx.subscribe());
        tasks.spawn(async move {
            tarantula_server::evaluation::run_worker(
                pool,
                backend,
                tarantula_server::evaluation::Options::default(),
                std::time::Duration::from_secs(30),
                stop,
            )
            .await;
            Ok(())
        });
    }
    // Schedules whose executor is the SERVER (04-T12): the policy evaluation and the internal runs.
    let (schedule_pool, schedule_stop) = (database.clone(), shutdown_tx.subscribe());
    if components.workers {
        tasks.spawn(async move {
            tarantula_server::schedules_server::run_worker(
                schedule_pool,
                std::time::Duration::from_secs(30),
                schedule_stop,
            )
            .await;
            Ok(())
        });
    }
    // The state machine of the changes to equipment (04-T5): snapshot, lease and verification. With the signing key, only
    // an action whose SIGNED model declares `error_patterns` and `prompt` is writable (`changes::writable_by_model`); no
    // shipped model does yet, so the worker only expires and verifies what a model that declares it opens.
    let (change_pool, change_stop) = (database.clone(), shutdown_tx.subscribe());
    let notification_stop = shutdown_tx.subscribe();
    let (sweeper_pool, sweeper_stop) = (database.clone(), shutdown_tx.subscribe());
    if components.workers {
        tasks.spawn(async move {
            tarantula_server::changes::run_worker(
                change_pool,
                std::time::Duration::from_secs(5),
                change_stop,
            )
            .await;
            Ok(())
        });
        // Automatic correction (07-T18): only with the signing key (without it nothing can be authorized, 07-T16) and only
        // under an authorization of automation an administrator gave; the rule of what may be written is the same as above.
        if let Some(Ok(signer)) = package_seed.as_ref().map(|seed| {
            tarantula_server::credential_delivery::PackageSigner::from_seed(seed).map(|signer| {
                std::sync::Arc::new(tarantula_server::write_authorizations::WriteSigner::new(
                    signer,
                ))
            })
        }) {
            let (automation_pool, automation_stop) = (database.clone(), shutdown_tx.subscribe());
            tasks.spawn(async move {
                tarantula_server::automation::run_worker(
                    automation_pool,
                    signer,
                    tarantula_server::changes::writable_by_model,
                    std::time::Duration::from_secs(15),
                    automation_stop,
                )
                .await;
                Ok(())
            });
        }
        tasks.spawn(async move {
            tarantula_server::notifications::run_worker(
                notifier,
                tarantula_server::notifications::CYCLE_EVERY,
                notification_stop,
            )
            .await;
            Ok(())
        });
        tasks.spawn(async move {
            tarantula_server::alerts::run_sweeper(
                sweeper_pool,
                tarantula_server::alerts::SWEEP_EVERY,
                sweeper_stop,
            )
            .await;
            Ok(())
        });
    }
    if let Some((backend, options)) = retention {
        let (retention_database, retention_shutdown) = (database.clone(), shutdown_tx.subscribe());
        tasks.spawn(async move {
            tarantula_server::retention::run_scheduler(
                retention_database,
                backend,
                options,
                retention_shutdown,
            )
            .await;
            Ok(())
        });
    }
    if let Some(backend) = s3_drain {
        let s3_shutdown = shutdown_tx.subscribe();
        tasks.spawn(async move {
            tarantula_server::artifact_s3::run_drain(
                backend,
                S3_DRAIN_BATCH,
                std::time::Duration::from_secs(60),
                s3_shutdown,
            )
            .await;
            Ok(())
        });
    }
    if let Some((exporter, interval)) = git_export {
        let git_shutdown = shutdown_tx.subscribe();
        tasks.spawn(async move {
            tarantula_server::git_export::run_scheduler(exporter, interval, git_shutdown).await;
            Ok(())
        });
    }
    // The retention of the remote terminal (05-FIA): tickets of 24 h, sessions of 365 days and recordings of 30 days, item by
    // item in the database, apart from the retention of the artifacts (which needs the channel of the AGENTs).
    // Held: a restored database is looked at before anything in it is purged (07-T5, D4).
    let (terminal_pool, terminal_stop) = (database.clone(), shutdown_tx.subscribe());
    if components.workers {
        tasks.spawn(async move {
            tarantula_server::terminal_api::run_purge(
                terminal_pool,
                tarantula_server::terminal_api::PURGE_FIRST,
                tarantula_server::terminal_api::PURGE_EVERY,
                terminal_stop,
            )
            .await;
            Ok(())
        });
    }
    // The supervisor of collection jobs (03-T13): a running job whose lease ended becomes uncertain
    // (never repeated by itself) and a job whose authorization ended is closed.
    let supervisor_shutdown = shutdown_tx.subscribe();
    let supervisor_database = database.clone();
    if components.workers {
        tasks.spawn(async move {
            tarantula_server::dispatch::run_supervisor(
                supervisor_database,
                std::time::Duration::from_secs(15),
                supervisor_shutdown,
            )
            .await;
            Ok(())
        });
    }
    if let Some((grpc_database, grpc_artifacts, grpc_bind, certificate, key, client_ca, uploads)) =
        grpc_task
    {
        let grpc_shutdown = shutdown_tx.subscribe();
        // No modo managed a sessao tambem renova a folha: precisa da autoridade e da janela.
        let renewal =
            enroll_task
                .as_ref()
                .map(|(authority, ..)| tarantula_server::agents::RenewalPolicy {
                    authority: std::sync::Arc::clone(authority),
                    window_seconds: renewal_window_seconds,
                });
        tasks.spawn(async move {
            tarantula_server::agents::serve_with_options(
                grpc_database,
                grpc_artifacts,
                grpc_bind,
                std::path::Path::new(&certificate),
                std::path::Path::new(&key),
                std::path::Path::new(&client_ca),
                tarantula_server::agents::SessionOptions {
                    pki_mode,
                    renewal,
                    credential_delivery,
                    artifacts: Some(uploads),
                    operation_packages,
                },
                wait_for_shutdown(grpc_shutdown),
            )
            .await
            .map_err(|error| error.to_string())
        });
    }
    if let Some((authority, enroll_bind, certificate, key)) = enroll_task {
        let enroll_shutdown = shutdown_tx.subscribe();
        let enroll_state =
            tarantula_server::agent_enroll_http::EnrollState::new(database.clone(), authority)
                .with_limits(limits.enroll_rate);
        let enroll_connections = limits.enroll_connections;
        tasks.spawn(async move {
            let tcp = TcpListener::bind(enroll_bind)
                .await
                .map_err(|error| error.to_string())?;
            tarantula_server::agent_enroll_http::serve_with_limits(
                enroll_state,
                tcp,
                std::path::Path::new(&certificate),
                std::path::Path::new(&key),
                enroll_connections,
                wait_for_shutdown(enroll_shutdown),
            )
            .await
            .map_err(|error| error.to_string())
        });
    }
    let first_result = tokio::select! {
        result = tasks.join_next() => result,
        _ = shutdown_signal() => None,
    };
    let _ = shutdown_tx.send(true);
    // Orderly stop: every terminal session is told to end (`server_shutdown`) at once, before the servers wait for their
    // connections (a session in the relay would otherwise hold the graceful shutdown). What is not closed in time
    // is closed as `server_restart` by the next start.
    tarantula_server::terminal::links()
        .close_all(tarantula_server::terminal::CloseReason::ServerShutdown);
    let mut failure = first_result.and_then(|result| {
        result
            .map_err(std::io::Error::other)
            .and_then(|result| result.map_err(std::io::Error::other))
            .err()
    });
    while let Some(result) = tasks.join_next().await {
        if failure.is_none() {
            failure = result
                .map_err(std::io::Error::other)
                .and_then(|result| result.map_err(std::io::Error::other))
                .err();
        }
    }
    if let Some(error) = failure {
        return Err(Box::new(error));
    }
    Ok(())
}

/// The four interactive commands show or read secrets: refuse before even connecting to the
/// database when the terminal is not interactive (the flows check again, as a second line).
fn require_terminal() -> Result<(), Box<dyn Error>> {
    tarantula_server::console::require_interactive(&tarantula_server::console::StdTerminal)
}

async fn bootstrap() -> Result<(), Box<dyn Error>> {
    require_terminal()?;
    tarantula_server::bootstrap::run(runtime_database().await?).await
}

async fn recover_account() -> Result<(), Box<dyn Error>> {
    require_terminal()?;
    let database = runtime_database().await?;
    let key = tarantula_server::bootstrap::load_encryption_key()?;
    tarantula_server::credentials::verify_totp_key(&database, &key).await?;
    tarantula_server::recovery::run(database, key).await
}

async fn recover_with_material() -> Result<(), Box<dyn Error>> {
    require_terminal()?;
    // The signed list is only needed when the operator chooses to set a new password; why it is
    // unusable (missing or invalid configuration) is told then.
    let blocklist = tarantula_server::blocked_passwords::SignedPasswordBlocklist::from_env();
    let database = recovery_database().await?;
    let key = tarantula_server::bootstrap::load_encryption_key()?;
    tarantula_server::credentials::verify_totp_key(&database, &key).await?;
    tarantula_server::console::recover_with_material(
        &mut tarantula_server::console::StdTerminal,
        &database,
        &key,
        blocklist.as_ref(),
    )
    .await
}

async fn rotate_recovery_material() -> Result<(), Box<dyn Error>> {
    require_terminal()?;
    let database = recovery_database().await?;
    let key = tarantula_server::bootstrap::load_encryption_key()?;
    tarantula_server::credentials::verify_totp_key(&database, &key).await?;
    tarantula_server::console::rotate_recovery_material(
        &mut tarantula_server::console::StdTerminal,
        &database,
        &key,
    )
    .await
}

async fn recovery_database() -> Result<PgPool, Box<dyn Error>> {
    // The only place that opens the console pool; it also enforces the login invariants.
    tarantula_server::runtime_guard::connect_recovery(
        &env::var("TARANTULA_RECOVERY_DATABASE_URL")?,
        4,
    )
    .await
}

async fn runtime_database() -> Result<PgPool, Box<dyn Error>> {
    // Pool of `bootstrap` and `recover-account` (default size). `serve` opens its own, sized by `ScaleLimits`, through the same
    // `runtime_guard`, which enforces the login invariants either way.
    tarantula_server::runtime_guard::connect_runtime(
        &env::var("TARANTULA_DATABASE_URL")?,
        tarantula_server::scale_limits::DEFAULT_POOL_MAX,
    )
    .await
}

async fn wait_for_shutdown(mut shutdown: tokio::sync::watch::Receiver<bool>) {
    let _ = shutdown.wait_for(|is_shutdown| *is_shutdown).await;
}

async fn shutdown_signal() {
    let ctrl_c = async {
        if let Err(error) = tokio::signal::ctrl_c().await {
            eprintln!("Could not register Ctrl-C handler: {error}");
        }
    };

    #[cfg(unix)]
    let terminate = async {
        use tokio::signal::unix::{SignalKind, signal};
        match signal(SignalKind::terminate()) {
            Ok(mut signal) => {
                signal.recv().await;
            }
            Err(error) => eprintln!("Could not register SIGTERM handler: {error}"),
        }
    };

    #[cfg(not(unix))]
    let terminate = std::future::pending::<()>();

    // Servico do Windows: o Stop/Shutdown do SCM segue o mesmo caminho de encerramento limpo.
    #[cfg(windows)]
    let service_stop = SERVICE_STOP.notified();
    #[cfg(not(windows))]
    let service_stop = std::future::pending::<()>();

    tokio::select! {
        _ = ctrl_c => {},
        _ = terminate => {},
        _ = service_stop => {},
    }
}
