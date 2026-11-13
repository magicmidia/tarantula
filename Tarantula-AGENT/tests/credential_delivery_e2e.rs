//! 03-T10, ponta a ponta: o SERVER real (sessao gRPC mTLS, PostgreSQL descartavel, entrega
//! autorizada e auditada) e o AGENT real (`AgentSyncClient`, verificador, cofre local SQLite, cofre
//! externo falso) para os tres modos por organizacao. Mostra que o pacote chega cifrado e assinado,
//! que renovacao, recusas e expiracao se comportam como o contrato diz e que nenhum segredo aparece
//! na auditoria.
//!
//! PostgreSQL em loopback (`tarantula_test_*` ou `*_e2e`, dono sem BYPASSRLS) e `openssl` no PATH.

mod common;
mod vault_support;

use std::{
    env,
    sync::Arc,
    time::{SystemTime, UNIX_EPOCH},
};

use ring::digest::{SHA256, digest};
use sqlx::{PgPool, postgres::PgPoolOptions};
use tarantula_agent::{
    credential_bundle::{BundleVerifier, PendingRequest, accept_into_vault, apply_refusal},
    key_provider::ClientTlsIdentity,
    protocol::{
        AgentFrame, AgentHello, ServerFrame, SessionErrorCode, agent_frame,
        agent_session_client::AgentSessionClient, server_frame,
    },
    session::{AgentSyncClient, CredentialReply},
    spool::{OrganizationId, OrganizationStore},
    vault::{
        CredentialOrigin, CredentialSource, CredentialUnavailable, ExpirationScope, LocalVault,
        OrganizationVaultPolicy, VaultMode,
    },
};
use tarantula_server::{
    agents::{self, SessionOptions},
    artifacts::ArtifactStore,
    credential_delivery::{CredentialDelivery, PackageSigner},
    credential_profiles::CredentialVault,
    pki::PkiMode,
};
use tokio::{
    net::TcpListener,
    sync::{mpsc, oneshot},
};
use vault_support::{
    SENTINEL, at,
    fake_vault::{Behavior, FakeVault, SSH, Token, external, http},
    no_time, organization_key, trusted,
};
use zeroize::Zeroizing;

static SERVER_MIGRATOR: sqlx::migrate::Migrator = sqlx::migrate!("../Tarantula-SERVER/migrations");

const CREDENTIAL_KEY: [u8; 32] = [0x43; 32];
const SIGNING_SEED: [u8; 32] = [0x51; 32];

fn now() -> i64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .unwrap()
        .as_secs() as i64
}

fn hex(bytes: &[u8]) -> String {
    bytes.iter().map(|byte| format!("{byte:02x}")).collect()
}

struct Database {
    migration: PgPool,
    runtime: PgPool,
}

async fn database() -> Option<Database> {
    let (Ok(migration_url), Ok(runtime_url)) = (
        env::var("TARANTULA_TEST_MIGRATION_DATABASE_URL"),
        env::var("TARANTULA_TEST_DATABASE_URL"),
    ) else {
        assert!(
            env::var("TARANTULA_TEST_REQUIRE_DB").as_deref() != Ok("1"),
            "TARANTULA_TEST_REQUIRE_DB=1 but the isolated PostgreSQL credentials are not configured"
        );
        eprintln!("skipped: isolated PostgreSQL credentials are not configured");
        return None;
    };
    assert!(
        migration_url.contains("@127.0.0.1:") && runtime_url.contains("@127.0.0.1:"),
        "database URLs must be loopback-only"
    );
    let expected = env::var("TARANTULA_TEST_EXPECTED_DATABASE")
        .unwrap_or_else(|_| "tarantula_agent_e2e".to_owned());
    assert!(
        expected.starts_with("tarantula_test_") || expected.ends_with("_e2e"),
        "refusing database name {expected:?}"
    );
    let migration = PgPoolOptions::new()
        .max_connections(2)
        .after_connect(|connection, _| {
            Box::pin(async move {
                sqlx::query("SELECT set_config('tarantula.global_administrator','true',false)")
                    .execute(connection)
                    .await?;
                Ok(())
            })
        })
        .connect(&migration_url)
        .await
        .expect("connect disposable migration database");
    let name: String = sqlx::query_scalar("SELECT current_database()")
        .fetch_one(&migration)
        .await
        .unwrap();
    assert_eq!(name, expected);
    let privileged: bool = sqlx::query_scalar(
        "SELECT rolsuper OR rolbypassrls FROM pg_roles WHERE rolname = session_user",
    )
    .fetch_one(&migration)
    .await
    .unwrap();
    assert!(!privileged, "the migration login bypasses RLS");
    SERVER_MIGRATOR
        .run(&migration)
        .await
        .expect("apply SERVER migrations");
    let runtime = PgPoolOptions::new()
        .max_connections(4)
        .after_connect(|connection, _| {
            Box::pin(async move {
                sqlx::query("SET ROLE tarantula_runtime")
                    .execute(connection)
                    .await?;
                Ok(())
            })
        })
        .connect(&runtime_url)
        .await
        .expect("connect disposable runtime database");
    Some(Database { migration, runtime })
}

/// Seals a profile with the real 03-T9 vault and links it to the asset.
async fn profile(
    database: &Database,
    organization: &str,
    asset: &str,
    kind: &str,
    username: Option<&str>,
    secret_json: &str,
    expires_in: Option<i64>,
) -> String {
    let id: String = sqlx::query_scalar(
        "INSERT INTO tarantula.credential_profiles(organization_id,name,kind,username,expires_at) VALUES ($1,$2,$3,$4,CASE WHEN $5::bigint IS NULL THEN NULL ELSE clock_timestamp()+make_interval(secs=>$5::bigint) END) RETURNING id",
    )
    .bind(organization)
    .bind(format!("p-{}", hex(&common_random())))
    .bind(kind)
    .bind(username)
    .bind(expires_in)
    .fetch_one(&database.migration)
    .await
    .unwrap();
    seal_secret(database, organization, &id, 1, secret_json, true).await;
    sqlx::query("INSERT INTO tarantula.asset_credentials(organization_id,asset_id,credential_id,priority) VALUES ($1,$2,$3,1)")
        .bind(organization)
        .bind(asset)
        .bind(&id)
        .execute(&database.migration)
        .await
        .unwrap();
    id
}

async fn seal_secret(
    database: &Database,
    organization: &str,
    id: &str,
    revision: i64,
    secret_json: &str,
    insert: bool,
) {
    let sealed = CredentialVault::new(&CREDENTIAL_KEY)
        .unwrap()
        .seal(organization, id, revision, secret_json.as_bytes())
        .unwrap();
    if insert {
        sqlx::query("INSERT INTO tarantula.credential_secrets(organization_id,credential_id,nonce,ciphertext) VALUES ($1,$2,$3,$4)")
            .bind(organization)
            .bind(id)
            .bind(sealed.nonce.as_slice())
            .bind(&sealed.ciphertext)
            .execute(&database.migration)
            .await
            .unwrap();
    } else {
        sqlx::query("UPDATE tarantula.credential_secrets SET nonce=$3,ciphertext=$4,updated_at=clock_timestamp() WHERE organization_id=$1 AND credential_id=$2")
            .bind(organization)
            .bind(id)
            .bind(sealed.nonce.as_slice())
            .bind(&sealed.ciphertext)
            .execute(&database.migration)
            .await
            .unwrap();
        sqlx::query("UPDATE tarantula.credential_profiles SET secret_revision=$3,revision=revision+1 WHERE organization_id=$1 AND id=$2")
            .bind(organization)
            .bind(id)
            .bind(revision)
            .execute(&database.migration)
            .await
            .unwrap();
    }
}

fn common_random() -> [u8; 8] {
    let mut bytes = [0_u8; 8];
    ring::rand::SecureRandom::fill(&ring::rand::SystemRandom::new(), &mut bytes).unwrap();
    bytes
}

/// A bare session at protocol minor `minor`: the helper returns the sender and the reply stream
/// after the SERVER accepted the hello.
async fn raw_session(
    uri: &str,
    ca_pem: &[u8],
    identity: &ClientTlsIdentity,
    agent_id: [u8; 16],
    minor: u32,
) -> (mpsc::Sender<AgentFrame>, tonic::Streaming<ServerFrame>, u32) {
    let tls = identity.client_tls_config(ca_pem, "localhost").unwrap();
    let channel = tonic::transport::Endpoint::from_shared(uri.to_owned())
        .unwrap()
        .tls_config(tls)
        .unwrap()
        .connect()
        .await
        .unwrap();
    let (sender, receiver) = mpsc::channel(4);
    sender
        .send(AgentFrame {
            body: Some(agent_frame::Body::Hello(AgentHello {
                protocol_major: 1,
                protocol_minor: minor,
                agent_instance_id: agent_id.to_vec(),
                boot_id: vec![0x73; 16],
                pending: Vec::new(),
                organizations: Vec::new(),
                enrollment_token: Vec::new(),
                packages_held: Vec::new(),
            })),
        })
        .await
        .unwrap();
    let mut stream = AgentSessionClient::new(channel)
        .stream_session(tonic::Request::new(
            tokio_stream::wrappers::ReceiverStream::new(receiver),
        ))
        .await
        .unwrap()
        .into_inner();
    let Some(server_frame::Body::Accepted(accepted)) =
        stream.message().await.unwrap().and_then(|frame| frame.body)
    else {
        panic!("the session was not accepted");
    };
    (sender, stream, accepted.protocol_minor)
}

/// Sends one `CredentialRequest` and returns the SERVER's answer.
async fn ask_raw(
    sender: &mpsc::Sender<AgentFrame>,
    stream: &mut tonic::Streaming<ServerFrame>,
    organization: &str,
    credential: &str,
) -> server_frame::Body {
    let pending = PendingRequest::new(
        &OrganizationId::new(organization.to_owned()).unwrap(),
        credential,
    )
    .unwrap();
    sender
        .send(AgentFrame {
            body: Some(agent_frame::Body::CredentialRequest(pending.message())),
        })
        .await
        .unwrap();
    stream
        .message()
        .await
        .unwrap()
        .and_then(|frame| frame.body)
        .expect("an answer")
}

struct Running {
    port: u16,
    stop: oneshot::Sender<()>,
    task: tokio::task::JoinHandle<()>,
}

async fn start_server(
    database: &Database,
    scratch: &std::path::Path,
    paths: &(std::path::PathBuf, std::path::PathBuf, std::path::PathBuf),
    delivery: Option<Arc<CredentialDelivery>>,
) -> Running {
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let port = listener.local_addr().unwrap().port();
    let artifacts = Arc::new(ArtifactStore::new(scratch.join("artifacts"), &[0x62; 32]).unwrap());
    let (stop, rx) = oneshot::channel();
    let (runtime, paths) = (database.runtime.clone(), paths.clone());
    let task = tokio::spawn(async move {
        agents::serve_with_listener_options(
            runtime,
            artifacts,
            listener,
            &paths.0,
            &paths.1,
            &paths.2,
            SessionOptions {
                pki_mode: PkiMode::External,
                renewal: None,
                credential_delivery: delivery,
                artifacts: None,
                operation_packages: None,
            },
            async move {
                let _ = rx.await;
            },
        )
        .await
        .unwrap();
    });
    Running { port, stop, task }
}

impl Running {
    async fn shutdown(self) {
        let _ = self.stop.send(());
        let _ = self.task.await;
    }
}

#[tokio::test]
async fn the_real_server_delivers_credentials_to_the_real_agent_in_every_mode() {
    let Some(db) = database().await else { return };
    let scratch = tempfile::tempdir().unwrap();
    let ca = common::TestCa::new();
    let (server_cert, server_key) = ca.server_identity();
    let paths = (
        scratch.path().join("server.pem"),
        scratch.path().join("server.key"),
        scratch.path().join("ca.pem"),
    );
    std::fs::write(&paths.0, &server_cert).unwrap();
    std::fs::write(&paths.1, &server_key).unwrap();
    std::fs::write(&paths.2, ca.ca_pem()).unwrap();

    // The AGENT's mTLS identity: key and CSR from openssl, certificate from the test CA.
    let agent_dir = tempfile::tempdir().unwrap();
    assert!(common::openssl(
        agent_dir.path(),
        &[
            "req",
            "-newkey",
            "ec",
            "-pkeyopt",
            "ec_paramgen_curve:prime256v1",
            "-nodes",
            "-keyout",
            "agent.key",
            "-out",
            "agent.csr",
            "-subj",
            "/CN=Tarantula-Y2-Agent"
        ]
    ));
    let csr = std::fs::read_to_string(agent_dir.path().join("agent.csr")).unwrap();
    let chain = ca.issue(&csr, "agent", false);
    let identity = ClientTlsIdentity::from_pem(
        chain.clone(),
        Zeroizing::new(std::fs::read(agent_dir.path().join("agent.key")).unwrap()),
    )
    .unwrap();

    // Fixtures: organizations A and B, an asset and an enrollment grant for A.
    let unique = hex(&common_random());
    let agent_id: [u8; 16] = digest(&SHA256, unique.as_bytes()).as_ref()[..16]
        .try_into()
        .unwrap();
    let token = format!(
        "TARENR_{}",
        hex(digest(&SHA256, unique.as_bytes()).as_ref())
    );
    let org_a: String =
        sqlx::query_scalar("INSERT INTO tarantula.organizations(name) VALUES ($1) RETURNING id")
            .bind(format!("y2-a-{unique}"))
            .fetch_one(&db.migration)
            .await
            .unwrap();
    let org_b: String =
        sqlx::query_scalar("INSERT INTO tarantula.organizations(name) VALUES ($1) RETURNING id")
            .bind(format!("y2-b-{unique}"))
            .fetch_one(&db.migration)
            .await
            .unwrap();
    let asset_a: String = sqlx::query_scalar("INSERT INTO tarantula.assets(organization_id,hostname,display_name,status) VALUES ($1,$2,'a','active') RETURNING id").bind(&org_a).bind(format!("a-{unique}.example.test")).fetch_one(&db.migration).await.unwrap();
    let asset_b: String = sqlx::query_scalar("INSERT INTO tarantula.assets(organization_id,hostname,display_name,status) VALUES ($1,$2,'b','active') RETURNING id").bind(&org_b).bind(format!("b-{unique}.example.test")).fetch_one(&db.migration).await.unwrap();
    let creator: String = sqlx::query_scalar("INSERT INTO tarantula.users(username,display_name,password_hash,encrypted_totp_secret,is_global_administrator) VALUES ($1,'creator','test-hash',$2,true) RETURNING id").bind(format!("y2-{unique}")).bind([0x44_u8; 32].as_slice()).fetch_one(&db.migration).await.unwrap();
    sqlx::query("INSERT INTO tarantula.agent_enrollment_grants(grant_id,organization_id,token_sha256,issued_by,expires_at) VALUES ($1,$2,$3,$4,clock_timestamp()+interval '10 minutes')")
        .bind(hex(&agent_id)).bind(&org_a).bind(digest(&SHA256, token.as_bytes()).as_ref()).bind(&creator).execute(&db.migration).await.unwrap();
    sqlx::query("INSERT INTO tarantula.credential_delivery_policy(organization_id,local_copy_allowed) VALUES ($1,true)").bind(&org_a).execute(&db.migration).await.unwrap();
    let cred = profile(
        &db,
        &org_a,
        &asset_a,
        "ssh_password",
        Some("svc-tarantula"),
        &format!(r#"{{"password":"{SENTINEL}"}}"#),
        None,
    )
    .await;
    let cred_b = profile(
        &db,
        &org_b,
        &asset_b,
        "snmp_v2c",
        None,
        r#"{"community":"org-b-community"}"#,
        None,
    )
    .await;
    let short = profile(
        &db,
        &org_a,
        &asset_a,
        "https_token",
        None,
        r#"{"token":"short-lived"}"#,
        Some(3_600),
    )
    .await;

    let delivery = Arc::new(CredentialDelivery::new(
        CredentialVault::new(&CREDENTIAL_KEY).unwrap(),
        PackageSigner::from_seed(&SIGNING_SEED).unwrap(),
    ));
    let verifier = BundleVerifier::new(delivery.public_key(), agent_id);
    let server = start_server(&db, scratch.path(), &paths, Some(delivery.clone())).await;
    let uri = format!("https://127.0.0.1:{}", server.port);
    let connect = |token: Option<&str>| {
        let (uri, ca_pem, identity) = (uri.clone(), ca.ca_pem(), identity.clone());
        let token = token.map(|token| Zeroizing::new(token.as_bytes().to_vec()));
        async move {
            let client = AgentSyncClient::connect_mtls_with_identity(
                &uri,
                &ca_pem,
                "localhost",
                &identity,
                agent_id,
                [0x73; 16],
            )
            .await
            .unwrap();
            match token {
                Some(token) => client.with_enrollment_token(token).unwrap(),
                None => client,
            }
        }
    };

    // The AGENT enrolls with the one-time grant (an empty synchronization is enough).
    let spool = tempfile::tempdir().unwrap();
    let store = OrganizationStore::open(
        spool.path(),
        OrganizationId::new(org_a.clone()).unwrap(),
        Zeroizing::new([0x28; 32]),
    )
    .await
    .unwrap();
    connect(Some(&token))
        .await
        .sync_pending(&store)
        .await
        .unwrap();

    // The AGENT-side vault of organization A, and its own trusted time.
    let vault_dir = tempfile::tempdir().unwrap();
    let vault = LocalVault::open(
        vault_dir.path(),
        OrganizationId::new(org_a.clone()).unwrap(),
        &organization_key(7),
    )
    .await
    .unwrap();
    let time = &at(trusted(now(), now()));
    let request = |credential: &str| PendingRequest::new(vault.organization(), credential).unwrap();
    let fetch = |credential: String| {
        let (connect, verifier, vault) = (&connect, &verifier, &vault);
        let pending = request(&credential);
        async move {
            let message = pending.message();
            let (verifier, vault) = (verifier, vault);
            let mut client = connect(None).await;
            client
                .request_credential(message, |bundle| async move {
                    accept_into_vault(verifier, pending, &bundle, time, vault).await
                })
                .await
                .unwrap()
        }
    };

    // 1. Delivery: stored encrypted, resolved, audited without the secret, acknowledged once.
    assert_eq!(
        fetch(cred.clone()).await,
        CredentialReply::Delivered { stored: true }
    );
    let local_only = CredentialSource::new(
        OrganizationVaultPolicy {
            mode: VaultMode::LocalOnly,
            expiration: ExpirationScope::AffectedOperations,
        },
        Some(vault),
        None,
    )
    .unwrap();
    let resolved = local_only.resolve_revision(&cred, 1, time).await.unwrap();
    assert_eq!(
        (resolved.material.kind(), resolved.material.username()),
        ("ssh_password", Some("svc-tarantula"))
    );
    assert_eq!(resolved.material.field("password"), Some(SENTINEL));
    let on_disk: Vec<u8> = std::fs::read_dir(vault_dir.path().canonicalize().unwrap().join(&org_a))
        .unwrap()
        .flat_map(|e| std::fs::read(e.unwrap().path()).unwrap())
        .collect();
    assert!(
        !on_disk
            .windows(SENTINEL.len())
            .any(|w| w == SENTINEL.as_bytes()),
        "the vault file holds no clear secret"
    );

    let (issued_at, valid_until, acked, stored): (i64, i64, bool, Option<bool>) = sqlx::query_as(
        "SELECT floor(extract(epoch FROM issued_at))::bigint,floor(extract(epoch FROM valid_until))::bigint,acked_at IS NOT NULL,stored FROM tarantula.credential_deliveries WHERE organization_id=$1 AND credential_id=$2",
    ).bind(&org_a).bind(&cred).fetch_one(&db.migration).await.unwrap();
    assert!(valid_until - issued_at >= 80 * 86_400 && acked && stored == Some(true));

    // 2. A rotation at the SERVER (revision 2) reaches the AGENT; the same revision renews the validity.
    seal_secret(
        &db,
        &org_a,
        &cred,
        2,
        r#"{"password":"rotated-password"}"#,
        false,
    )
    .await;
    // The vault is owned by `local_only` now: reach it through the source.
    let local = local_only.local().unwrap();
    let pending = PendingRequest::new(local.organization(), &cred).unwrap();
    let message = pending.message();
    let mut client = connect(None).await;
    let verifier_ref = &verifier;
    let reply = client
        .request_credential(message, |bundle| async move {
            accept_into_vault(verifier_ref, pending, &bundle, time, local).await
        })
        .await
        .unwrap();
    assert_eq!(reply, CredentialReply::Delivered { stored: true });
    let rotated = local_only.resolve_revision(&cred, 2, time).await.unwrap();
    assert_eq!(rotated.material.field("password"), Some("rotated-password"));
    // The package decides the revision: an older or a newer reference than the copy is refused, never guessed.
    for referenced in [1, 3] {
        assert_eq!(
            local_only
                .resolve_revision(&cred, referenced, time)
                .await
                .err(),
            Some(CredentialUnavailable::RevisionMismatch),
            "revision {referenced}"
        );
    }
    assert_eq!(
        local
            .stored_version(&cred)
            .await
            .unwrap()
            .map(|(revision, _)| revision),
        Some(2)
    );

    // 3. The SERVER refuses what the AGENT may not have: another organization's profile (with the
    // organization claimed or not), an unknown id; the answer says nothing about which.
    let unavailable = |reason: &str| CredentialReply::Unavailable {
        retryable: false,
        code: SessionErrorCode::SessionErrorCredentialUnavailable as i32,
        reason: reason.to_owned(),
    };
    for (organization, credential, reason) in [
        (&org_b, &cred_b, "binding_inactive"),
        (&org_a, &cred_b, "credential_unavailable"),
        (
            &org_a,
            &"not-a-profile".to_owned(),
            "credential_unavailable",
        ),
    ] {
        let pending = PendingRequest::new(
            &OrganizationId::new(organization.clone()).unwrap(),
            credential,
        )
        .unwrap();
        let message = pending.message();
        let mut client = connect(None).await;
        let reply = client
            .request_credential(message, |_| async { panic!("nothing may be delivered") })
            .await
            .unwrap();
        assert_eq!(reply, unavailable(reason), "{organization}/{credential}");
        drop(pending);
    }
    // A profile that expired cannot be delivered either.
    sqlx::query("UPDATE tarantula.credential_profiles SET expires_at=clock_timestamp()-interval '1 second' WHERE id=$1").bind(&short).execute(&db.migration).await.unwrap();
    let pending = PendingRequest::new(local.organization(), &short).unwrap();
    let message = pending.message();
    let reply = connect(None)
        .await
        .request_credential(message, |_| async { panic!("nothing may be delivered") })
        .await
        .unwrap();
    assert_eq!(reply, unavailable("credential_expired"));
    drop(pending);

    // 4. Audit: delivered, acknowledged, refused; never the secret.
    let audit: Vec<(String, serde_json::Value)> = sqlx::query_as("SELECT action,details FROM tarantula.audit_events WHERE organization_id=$1 AND action LIKE 'credential.delivery%' OR (organization_id=$1 AND action='credential.delivered')")
        .bind(&org_a).fetch_all(&db.migration).await.unwrap();
    let count = |action: &str| audit.iter().filter(|(a, _)| a == action).count();
    assert_eq!(
        (
            count("credential.delivered"),
            count("credential.delivery_acked")
        ),
        (2, 2)
    );
    assert!(count("credential.delivery_refused") >= 2, "{audit:?}");
    for (action, details) in &audit {
        let text = format!("{action} {details}");
        assert!(
            !text.contains(SENTINEL) && !text.contains("rotated-password"),
            "{text}"
        );
    }

    // 5. Expiry on the AGENT: long after the validity, the copy is not used and the reason is typed.
    let future = &at(trusted(valid_until + 10, valid_until + 10));
    assert_eq!(
        local_only.resolve_revision(&cred, 2, future).await.err(),
        Some(CredentialUnavailable::Expired)
    );
    assert_eq!(
        local_only
            .resolve_revision(&cred, 2, &no_time())
            .await
            .err(),
        Some(CredentialUnavailable::TimeUnproven)
    );

    // 6. Combined mode with an external vault: the external vault wins while it answers, and the
    // copy delivered by the real SERVER is the authorized fallback only while it is unreachable.
    let fake = FakeVault::start(Behavior::Secret(SSH.to_vec())).await;
    let token_file = Token::new(vault_support::fake_vault::TOKEN);
    let vault_dir_2 = tempfile::tempdir().unwrap();
    let copy = LocalVault::open(
        vault_dir_2.path(),
        OrganizationId::new(org_a.clone()).unwrap(),
        &organization_key(7),
    )
    .await
    .unwrap();
    let pending = PendingRequest::new(copy.organization(), &cred).unwrap();
    let message = pending.message();
    let (verifier_ref, copy_ref) = (&verifier, &copy);
    let reply = connect(None)
        .await
        .request_credential(message, |bundle| async move {
            accept_into_vault(verifier_ref, pending, &bundle, time, copy_ref).await
        })
        .await
        .unwrap();
    assert_eq!(reply, CredentialReply::Delivered { stored: true });
    let combined = CredentialSource::new(
        OrganizationVaultPolicy {
            mode: VaultMode::Combined,
            expiration: ExpirationScope::AffectedOperations,
        },
        Some(copy),
        Some(external(&fake, &token_file, &org_a)),
    )
    .unwrap();
    let up = combined.resolve_revision(&cred, 2, time).await.unwrap();
    assert_eq!(
        (up.origin, up.material.field("password")),
        (CredentialOrigin::External, Some(SENTINEL))
    );
    fake.set(Behavior::Raw(http(
        "503 Service Unavailable",
        "application/json",
        b"{}",
    )));
    let down = combined.resolve_revision(&cred, 2, time).await.unwrap();
    assert_eq!(
        (down.origin, down.material.field("password")),
        (CredentialOrigin::Local, Some("rotated-password"))
    );
    fake.set(Behavior::Raw(http(
        "403 Forbidden",
        "application/json",
        b"{}",
    )));
    assert_eq!(
        combined.resolve_revision(&cred, 2, time).await.err(),
        Some(CredentialUnavailable::ExternalDenied),
        "a denial from the vault is not an outage"
    );

    // 6b. Protocol discipline: a session that negotiated 1.1 gets nothing (the delivery is 1.2),
    // and a session cannot ask more than the cap, however fast it is refused.
    let before: i64 = sqlx::query_scalar("SELECT count(*) FROM tarantula.credential_deliveries")
        .fetch_one(&db.migration)
        .await
        .unwrap();
    let (sender, mut stream, minor) = raw_session(&uri, &ca.ca_pem(), &identity, agent_id, 1).await;
    assert_eq!(minor, 1);
    let answer = ask_raw(&sender, &mut stream, &org_a, &cred).await;
    let server_frame::Body::Rejected(rejection) = answer else {
        panic!("a 1.1 session must not receive a bundle")
    };
    assert_eq!(
        (rejection.code, rejection.retryable),
        (
            SessionErrorCode::SessionErrorCredentialUnavailable as i32,
            false
        )
    );
    drop(sender);
    let after: i64 = sqlx::query_scalar("SELECT count(*) FROM tarantula.credential_deliveries")
        .fetch_one(&db.migration)
        .await
        .unwrap();
    assert_eq!(before, after, "nothing was issued to a 1.1 session");
    let (sender, mut stream, minor) = raw_session(&uri, &ca.ca_pem(), &identity, agent_id, 2).await;
    assert_eq!(minor, 2);
    for attempt in 0..64 {
        let answer = ask_raw(&sender, &mut stream, &org_a, "no-such-profile").await;
        assert!(
            matches!(answer, server_frame::Body::Rejected(ref r) if r.code == SessionErrorCode::SessionErrorCredentialUnavailable as i32),
            "attempt {attempt}"
        );
    }
    let answer = ask_raw(&sender, &mut stream, &org_a, &cred).await;
    let server_frame::Body::Rejected(rejection) = answer else {
        panic!("over the cap nothing is delivered")
    };
    assert_eq!(
        (rejection.code, rejection.retryable),
        (SessionErrorCode::SessionErrorTemporary as i32, true)
    );
    drop(sender);

    // 7. The SERVER goes away: the local copy keeps working (offline autonomy), a new request fails closed.
    server.shutdown().await;
    assert_eq!(
        local_only
            .resolve_revision(&cred, 2, time)
            .await
            .unwrap()
            .origin,
        CredentialOrigin::Local
    );
    let local = local_only.local().unwrap();
    let _ = local;

    // 8. A SERVER without the delivery keys answers "unavailable" and sends nothing.
    let bare = start_server(&db, scratch.path(), &paths, None).await;
    let bare_uri = format!("https://127.0.0.1:{}", bare.port);
    let mut client = AgentSyncClient::connect_mtls_with_identity(
        &bare_uri,
        &ca.ca_pem(),
        "localhost",
        &identity,
        agent_id,
        [0x73; 16],
    )
    .await
    .unwrap();
    let pending = PendingRequest::new(&OrganizationId::new(org_a.clone()).unwrap(), &cred).unwrap();
    let message = pending.message();
    let reply = client
        .request_credential(message, |_| async { panic!("nothing may be delivered") })
        .await
        .unwrap();
    assert_eq!(
        reply,
        unavailable("Credential delivery is not available on this session.")
    );
    bare.shutdown().await;

    // 9. Revisao Senior M2: the newest package wins, even to SHORTEN the validity, and a refusal that
    // will not be lifted removes the copy. The server is back, with the policy it had.
    let again = start_server(&db, scratch.path(), &paths, Some(delivery.clone())).await;
    let again_uri = format!("https://127.0.0.1:{}", again.port);
    let fetch_again = |credential: &str| {
        let (uri, ca_pem, identity) = (again_uri.clone(), ca.ca_pem(), identity.clone());
        let pending = PendingRequest::new(local.organization(), credential).unwrap();
        let (verifier, local) = (&verifier, local);
        async move {
            let message = pending.message();
            let mut client = AgentSyncClient::connect_mtls_with_identity(
                &uri,
                &ca_pem,
                "localhost",
                &identity,
                agent_id,
                [0x73; 16],
            )
            .await
            .unwrap();
            client
                .request_credential(message, |bundle| async move {
                    accept_into_vault(
                        verifier,
                        pending,
                        &bundle,
                        &at(trusted(now(), now())),
                        local,
                    )
                    .await
                })
                .await
                .unwrap()
        }
    };
    let (_, before) = local.stored_version(&cred).await.unwrap().unwrap();
    tokio::time::sleep(std::time::Duration::from_millis(1_100)).await;
    sqlx::query("UPDATE tarantula.credential_profiles SET expires_at=clock_timestamp()+interval '2 hours' WHERE id=$1").bind(&cred).execute(&db.migration).await.unwrap();
    assert_eq!(
        fetch_again(&cred).await,
        CredentialReply::Delivered { stored: true }
    );
    let (_, after) = local.stored_version(&cred).await.unwrap().unwrap();
    assert!(
        after < before && after - now() <= 7_200,
        "the newer package shortened the validity: {before} -> {after}"
    );
    // The administrator withdraws the authorization: the SERVER says why, the AGENT drops its copy.
    sqlx::query("UPDATE tarantula.credential_delivery_policy SET local_copy_allowed=false,revision=revision+1 WHERE organization_id=$1").bind(&org_a).execute(&db.migration).await.unwrap();
    let reply = fetch_again(&cred).await;
    assert_eq!(reply, unavailable("local_copy_not_authorized"));
    assert!(apply_refusal(local, &cred, &reply).await.unwrap());
    assert_eq!(
        local_only
            .resolve_revision(&cred, 2, &at(trusted(now(), now())))
            .await
            .err(),
        Some(CredentialUnavailable::NotFound)
    );
    again.shutdown().await;
}
