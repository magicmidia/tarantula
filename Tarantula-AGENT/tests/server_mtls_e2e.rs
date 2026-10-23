use std::{
    env,
    net::SocketAddr,
    path::Path,
    process::{Child, Command, Stdio},
    sync::Arc,
    time::{Instant, SystemTime, UNIX_EPOCH},
};

use ring::digest::{SHA256, digest};
use sqlx::{PgPool, postgres::PgPoolOptions};
use tarantula_agent::{
    key_provider::ClientTlsIdentity,
    protocol::{
        AgentFrame, AgentHeartbeat, AgentHello, SessionErrorCode, agent_frame,
        agent_session_client::AgentSessionClient, server_frame,
    },
    session::AgentSyncClient,
    spool::{EventOrigin, OrganizationId, OrganizationStore},
    status_scheduler::run_due_tcp_statuses,
    trusted_time::{TimeEvidence, TrustedTime, TrustedTimeGuard},
};
use tarantula_contracts::status_event::{AgentStatusEvent, ObservedStatus};
use tarantula_server::{agents, artifacts::ArtifactStore};
use tokio::{
    net::TcpListener,
    sync::{mpsc, oneshot},
};
use zeroize::Zeroizing;

static SERVER_MIGRATOR: sqlx::migrate::Migrator = sqlx::migrate!("../Tarantula-SERVER/migrations");

fn trusted_time(unix_seconds: i64) -> TrustedTime {
    let now = Instant::now();
    let evidence = TimeEvidence::authenticated_sample(
        unix_seconds * 1_000,
        unix_seconds * 1_000,
        "boot-mtls-test",
        now,
    )
    .unwrap();
    TrustedTimeGuard::new("boot-mtls-test")
        .unwrap()
        .accept(Some(&evidence), now)
        .unwrap()
}

struct TestDatabase {
    migration: PgPool,
    runtime: PgPool,
}

fn skip_or_fail() {
    assert!(
        env::var("TARANTULA_TEST_REQUIRE_DB").as_deref() != Ok("1"),
        "TARANTULA_TEST_REQUIRE_DB=1 but the isolated PostgreSQL credentials are not configured"
    );
    eprintln!("skipped: isolated PostgreSQL credentials are not configured");
}

/// Somente bancos de teste descartaveis: `tarantula_test_*` ou `*_e2e`. O teste
/// migra e escreve no banco, entao qualquer outro nome (inclusive vindo do
/// ambiente) e recusado, nunca apenas comparado.
fn is_disposable_database_name(name: &str) -> bool {
    name.starts_with("tarantula_test_") || name.ends_with("_e2e")
}

/// Nome esperado do banco; `TARANTULA_TEST_EXPECTED_DATABASE` troca o padrao
/// `tarantula_agent_e2e` mas continua sujeito a `is_disposable_database_name`.
fn expected_database() -> String {
    expected_database_from(env::var("TARANTULA_TEST_EXPECTED_DATABASE").ok())
}

fn expected_database_from(from_environment: Option<String>) -> String {
    let name = from_environment.unwrap_or_else(|| "tarantula_agent_e2e".to_owned());
    assert!(
        is_disposable_database_name(&name),
        "refusing database name {name:?}: tests only run on tarantula_test_* or *_e2e databases"
    );
    name
}

#[test]
#[should_panic(expected = "refusing database name")]
fn an_environment_value_naming_a_non_disposable_database_is_refused() {
    expected_database_from(Some("tarantula_lab".to_owned()));
}

#[test]
fn the_environment_value_or_the_default_is_used_when_disposable() {
    assert_eq!(expected_database_from(None), "tarantula_agent_e2e");
    assert_eq!(
        expected_database_from(Some("tarantula_tc_agent_e2e".to_owned())),
        "tarantula_tc_agent_e2e"
    );
}

#[test]
fn only_disposable_database_names_are_accepted() {
    for good in [
        "tarantula_agent_e2e",
        "tarantula_tc_agent_e2e",
        "tarantula_test_x",
    ] {
        assert!(is_disposable_database_name(good), "{good}");
    }
    for bad in [
        "",
        "postgres",
        "tarantula_lab",
        "tarantula_tc_agent",
        "tarantula_tb_test_x",
        "e2e",
        "tarantula_e2e_prod",
    ] {
        assert!(!is_disposable_database_name(bad), "{bad}");
    }
}
async fn test_database() -> Option<TestDatabase> {
    let migration_url = match env::var("TARANTULA_TEST_MIGRATION_DATABASE_URL") {
        Ok(value) => value,
        Err(_) => {
            skip_or_fail();
            return None;
        }
    };
    let runtime_url = match env::var("TARANTULA_TEST_DATABASE_URL") {
        Ok(value) => value,
        Err(_) => {
            skip_or_fail();
            return None;
        }
    };
    assert!(
        migration_url.contains("@127.0.0.1:") && runtime_url.contains("@127.0.0.1:"),
        "mTLS E2E database URLs must be loopback-only"
    );
    // Fixtures are written by the schema owner, which is NOT a superuser in the intended setup
    // (forced RLS applies to it): its connections start in global-administrator context.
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
    let migration_database: String = sqlx::query_scalar("SELECT current_database()")
        .fetch_one(&migration)
        .await
        .unwrap();
    assert_eq!(migration_database, expected_database());
    // A non-superuser owner cannot create roles: the runtime role is pre-provisioned by the
    // cluster administrator and only created here when the owner is allowed to.
    let runtime_role_exists: bool = sqlx::query_scalar(
        "SELECT EXISTS(SELECT 1 FROM pg_roles WHERE rolname = 'tarantula_runtime')",
    )
    .fetch_one(&migration)
    .await
    .unwrap();
    if !runtime_role_exists {
        sqlx::query("CREATE ROLE tarantula_runtime NOLOGIN")
            .execute(&migration)
            .await
            .expect("bootstrap runtime role in disposable database");
    }
    let owner_privileged: bool = sqlx::query_scalar(
        "SELECT rolsuper OR rolbypassrls FROM pg_roles WHERE rolname = session_user",
    )
    .fetch_one(&migration)
    .await
    .unwrap();
    assert!(
        !owner_privileged,
        "the migration login is a superuser/BYPASSRLS role: RLS would be skipped, so this E2E would prove nothing"
    );
    SERVER_MIGRATOR
        .run(&migration)
        .await
        .expect("apply SERVER migrations to disposable database");
    let runtime = PgPoolOptions::new()
        .max_connections(1)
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
    let runtime_database: String = sqlx::query_scalar("SELECT current_database()")
        .fetch_one(&runtime)
        .await
        .unwrap();
    assert_eq!(runtime_database, expected_database());
    Some(TestDatabase { migration, runtime })
}

async fn run_server_child() {
    let runtime_url = env::var("TARANTULA_TEST_DATABASE_URL").expect("runtime DB URL");
    let database = PgPoolOptions::new()
        .max_connections(1)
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
        .expect("connect child SERVER to disposable runtime DB");
    let address: SocketAddr = env::var("TARANTULA_MTLS_CHILD_ADDRESS")
        .expect("child SERVER address")
        .parse()
        .unwrap();
    let listener = TcpListener::bind(address).await.unwrap();
    let artifacts = Arc::new(
        ArtifactStore::new(
            env::var("TARANTULA_MTLS_CHILD_ARTIFACT_DIR").expect("artifact directory"),
            &[0x62; 32],
        )
        .unwrap(),
    );
    agents::serve_with_listener(
        database,
        artifacts,
        listener,
        Path::new(&env::var("TARANTULA_MTLS_CHILD_CERT").unwrap()),
        Path::new(&env::var("TARANTULA_MTLS_CHILD_KEY").unwrap()),
        Path::new(&env::var("TARANTULA_MTLS_CHILD_CA").unwrap()),
        std::future::pending(),
    )
    .await
    .expect("child SERVER gRPC exited unexpectedly");
}

struct ServerChild(Child);

impl ServerChild {
    fn terminate(&mut self) {
        if self.0.try_wait().ok().flatten().is_none() {
            let _ = self.0.kill();
        }
        let _ = self.0.wait();
    }
}

impl Drop for ServerChild {
    fn drop(&mut self) {
        self.terminate();
    }
}

fn spawn_server_child(directory: &Path, address: SocketAddr) -> ServerChild {
    let child = Command::new(env::current_exe().expect("integration test executable"))
        .args([
            "--exact",
            "enrolled_mtls_agent_commits_event_and_unenrolled_identity_is_rejected",
            "--nocapture",
        ])
        .env("TARANTULA_MTLS_CHILD_SERVER", "1")
        .env("TARANTULA_MTLS_CHILD_ADDRESS", address.to_string())
        .env(
            "TARANTULA_MTLS_CHILD_ARTIFACT_DIR",
            directory.join("server-artifacts"),
        )
        .env("TARANTULA_MTLS_CHILD_CERT", directory.join("server.pem"))
        .env("TARANTULA_MTLS_CHILD_KEY", directory.join("server.key"))
        .env("TARANTULA_MTLS_CHILD_CA", directory.join("ca.pem"))
        .stdin(Stdio::null())
        .stdout(Stdio::null())
        .stderr(Stdio::null())
        .spawn()
        .expect("spawn isolated SERVER process");
    ServerChild(child)
}

async fn wait_for_server_child(child: &mut ServerChild, address: SocketAddr) {
    for _ in 0..100 {
        assert!(
            child.0.try_wait().unwrap().is_none(),
            "isolated SERVER process exited before accepting connections"
        );
        if tokio::net::TcpStream::connect(address).await.is_ok() {
            return;
        }
        tokio::time::sleep(std::time::Duration::from_millis(25)).await;
    }
    panic!("isolated SERVER process did not begin listening");
}

fn run_openssl(directory: &Path, arguments: &[&str]) {
    let result = Command::new("openssl")
        .current_dir(directory)
        .args(arguments)
        .output()
        .expect("OpenSSL must be installed for disposable mTLS integration test");
    assert!(result.status.success(), "disposable PKI generation failed");
}

fn synthetic_pki(directory: &Path) {
    run_openssl(
        directory,
        &[
            "req",
            "-x509",
            "-newkey",
            "rsa:2048",
            "-nodes",
            "-keyout",
            "ca.key",
            "-out",
            "ca.pem",
            "-subj",
            "/CN=Tarantula-Disposable-Test-CA",
            "-days",
            "1",
            "-addext",
            "basicConstraints=critical,CA:TRUE",
            "-addext",
            "keyUsage=critical,keyCertSign,cRLSign",
        ],
    );
    for (name, cn, extension, usage) in [
        ("server", "localhost", "server.ext", "serverAuth"),
        (
            "client",
            "Tarantula-Enrolled-Agent",
            "client.ext",
            "clientAuth",
        ),
        (
            "unknown",
            "Tarantula-Unenrolled-Agent",
            "unknown.ext",
            "clientAuth",
        ),
    ] {
        run_openssl(
            directory,
            &[
                "req",
                "-newkey",
                "rsa:2048",
                "-nodes",
                "-keyout",
                &format!("{name}.key"),
                "-out",
                &format!("{name}.csr"),
                "-subj",
                &format!("/CN={cn}"),
            ],
        );
        let extensions = format!(
            "basicConstraints=critical,CA:FALSE\nkeyUsage=critical,digitalSignature,keyEncipherment\nextendedKeyUsage={usage}\n{}",
            if name == "server" {
                "subjectAltName=DNS:localhost\n"
            } else {
                ""
            }
        );
        std::fs::write(directory.join(extension), extensions)
            .expect("write certificate extensions");
        run_openssl(
            directory,
            &[
                "x509",
                "-req",
                "-in",
                &format!("{name}.csr"),
                "-CA",
                "ca.pem",
                "-CAkey",
                "ca.key",
                "-CAcreateserial",
                "-out",
                &format!("{name}.pem"),
                "-days",
                "1",
                "-extfile",
                extension,
            ],
        );
    }
    run_openssl(
        directory,
        &[
            "x509",
            "-in",
            "client.pem",
            "-outform",
            "DER",
            "-out",
            "client.der",
        ],
    );
}

fn now() -> i64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .unwrap()
        .as_secs() as i64
}

#[tokio::test]
async fn enrolled_mtls_agent_commits_event_and_unenrolled_identity_is_rejected() {
    if env::var_os("TARANTULA_MTLS_CHILD_SERVER").is_some() {
        run_server_child().await;
        return;
    }
    let Some(database) = test_database().await else {
        return;
    };
    let scratch = tempfile::tempdir().unwrap();
    synthetic_pki(scratch.path());
    let fingerprint = digest(
        &SHA256,
        &std::fs::read(scratch.path().join("client.der")).unwrap(),
    );
    let unique = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .unwrap()
        .as_nanos()
        .to_string();
    let enrollment_token = format!(
        "TARENR_{}",
        encode_hex(digest(&SHA256, unique.as_bytes()).as_ref())
    );
    let agent_id = digest(&SHA256, unique.as_bytes()).as_ref()[..16].to_vec();
    let organization_id: String;
    let asset_id: String;
    let creator_id: String;
    {
        let mut transaction = database.migration.begin().await.unwrap();
        sqlx::query("SELECT set_config('tarantula.global_administrator','true',true)")
            .execute(&mut *transaction)
            .await
            .unwrap();
        organization_id = sqlx::query_scalar(
            "INSERT INTO tarantula.organizations(name) VALUES ($1) RETURNING id",
        )
        .bind(format!("mtls-e2e-{unique}"))
        .fetch_one(&mut *transaction)
        .await
        .unwrap();
        asset_id = sqlx::query_scalar(
            "INSERT INTO tarantula.assets(organization_id,hostname,display_name,management_ip,status) VALUES ($1,$2,$3,'127.0.0.1','active') RETURNING id",
        )
        .bind(&organization_id)
        .bind(format!("router-{unique}.example.test"))
        .bind("Synthetic router")
        .fetch_one(&mut *transaction)
        .await
        .unwrap();
        creator_id = sqlx::query_scalar(
            "INSERT INTO tarantula.users(username,display_name,password_hash,encrypted_totp_secret,is_global_administrator) VALUES ($1,$2,'test-hash',$3,true) RETURNING id",
        )
        .bind(format!("test-{unique}"))
        .bind("E2E creator")
        .bind([0x44_u8; 32].as_slice())
        .fetch_one(&mut *transaction)
        .await
        .unwrap();
        sqlx::query("INSERT INTO tarantula.agent_enrollment_grants(grant_id,organization_id,token_sha256,issued_by,expires_at) VALUES ($1,$2,$3,$4,clock_timestamp()+interval '10 minutes')")
            .bind(encode_hex(&agent_id))
            .bind(&organization_id)
            .bind(digest(&SHA256, enrollment_token.as_bytes()).as_ref())
            .bind(&creator_id)
            .execute(&mut *transaction)
            .await
            .unwrap();
        transaction.commit().await.unwrap();
    }
    let mut enrollment_probe = database.runtime.begin().await.unwrap();
    let probe: (Vec<u8>, i64, String) = sqlx::query_as(
        "SELECT agent_instance_id,session_epoch,organization_id FROM tarantula.consume_agent_enrollment_grant($1,$2,$3,$4)",
    )
    .bind(digest(&SHA256, enrollment_token.as_bytes()).as_ref())
    .bind(&agent_id)
    .bind(fingerprint.as_ref())
    .bind(&organization_id)
    .fetch_one(&mut *enrollment_probe)
    .await
    .expect("direct runtime enrollment probe");
    assert_eq!(probe.0, agent_id);
    enrollment_probe.rollback().await.unwrap();

    let artifact_root = scratch.path().join("server-artifacts");
    let artifact_key = [0x62; 32];
    let artifacts = Arc::new(ArtifactStore::new(&artifact_root, &artifact_key).unwrap());
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let address: SocketAddr = listener.local_addr().unwrap();
    let (shutdown_tx, shutdown_rx) = oneshot::channel();
    let database_for_server = database.runtime.clone();
    let artifacts_for_server = Arc::clone(&artifacts);
    let certificate_path = scratch.path().join("server.pem");
    let key_path = scratch.path().join("server.key");
    let ca_path = scratch.path().join("ca.pem");
    let server = tokio::spawn(async move {
        agents::serve_with_listener(
            database_for_server,
            artifacts_for_server,
            listener,
            &certificate_path,
            &key_path,
            &ca_path,
            async move {
                let _ = shutdown_rx.await;
            },
        )
        .await
    });

    let ca = std::fs::read(scratch.path().join("ca.pem")).unwrap();
    let client_identity = ClientTlsIdentity::from_pem(
        std::fs::read(scratch.path().join("client.pem")).unwrap(),
        Zeroizing::new(std::fs::read(scratch.path().join("client.key")).unwrap()),
    )
    .unwrap();
    let mut client = AgentSyncClient::connect_mtls_with_identity(
        &format!("https://127.0.0.1:{}", address.port()),
        &ca,
        "localhost",
        &client_identity,
        agent_id.clone().try_into().unwrap(),
        [0x73; 16],
    )
    .await
    .unwrap()
    .with_enrollment_token(Zeroizing::new(enrollment_token.into_bytes()))
    .unwrap();
    let local_root = scratch.path().join("agent-spool");
    let store = OrganizationStore::open(
        &local_root,
        OrganizationId::new(organization_id.clone()).unwrap(),
        Zeroizing::new([0x28; 32]),
    )
    .await
    .unwrap();
    let synthetic_asset_listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let schedule_now = now();
    let probe_port = i32::from(synthetic_asset_listener.local_addr().unwrap().port());
    let enrollment_sync = client.sync_pending(&store).await.unwrap();
    assert_eq!(enrollment_sync.confirmed, 0);
    let enrolled: (Vec<u8>, Vec<u8>, String) = sqlx::query_as(
        "SELECT identity.agent_instance_id,identity.certificate_sha256,binding.organization_id FROM tarantula.agent_identities identity JOIN tarantula.agent_organization_bindings binding USING(agent_instance_id) WHERE identity.agent_instance_id=$1",
    )
    .bind(&agent_id)
    .fetch_one(&database.migration)
    .await
    .unwrap();
    assert_eq!(enrolled.0, agent_id);
    assert_eq!(enrolled.1, fingerprint.as_ref());
    assert_eq!(enrolled.2, organization_id);

    let mut retry_client = AgentSyncClient::connect_mtls_with_identity(
        &format!("https://127.0.0.1:{}", address.port()),
        &ca,
        "localhost",
        &client_identity,
        agent_id.clone().try_into().unwrap(),
        [0x73; 16],
    )
    .await
    .unwrap()
    .with_enrollment_token(Zeroizing::new(
        format!(
            "TARENR_{}",
            encode_hex(digest(&SHA256, unique.as_bytes()).as_ref())
        )
        .into_bytes(),
    ))
    .unwrap();
    assert_eq!(
        retry_client.sync_pending(&store).await.unwrap().confirmed,
        0
    );

    let schedule_id = format!("status-e2e-{unique}");
    sqlx::query(
        "INSERT INTO tarantula.agent_status_schedules(schedule_id,organization_id,agent_instance_id,asset_id,revision,port,interval_seconds,next_due_at,expires_at,timeout_millis,created_by) VALUES ($1,$2,$3,$4,1,$5,60,to_timestamp($6),to_timestamp($7),2000,$8)",
    )
    .bind(&schedule_id)
    .bind(&organization_id)
    .bind(&agent_id)
    .bind(&asset_id)
    .bind(probe_port)
    .bind(schedule_now - 60)
    .bind(schedule_now + 3600)
    .bind(&creator_id)
    .execute(&database.migration)
    .await
    .unwrap();
    let initial_sync = client.sync_pending(&store).await.unwrap();
    assert_eq!(initial_sync.schedules_received, 1);
    assert_eq!(initial_sync.confirmed, 0);
    let generated = run_due_tcp_statuses(
        &store,
        trusted_time(schedule_now),
        EventOrigin::new([0x73; 16], 1).unwrap(),
    )
    .await
    .unwrap();
    assert_eq!(generated.len(), 1);
    let event = generated.into_iter().next().unwrap();
    let payload = store
        .pending()
        .await
        .unwrap()
        .into_iter()
        .find(|pending| pending.event_id == event.event_id)
        .unwrap()
        .payload;
    let report = client.sync_pending(&store).await.unwrap();
    assert_eq!(report.confirmed, 1);
    assert!(store.pending().await.unwrap().is_empty());
    sqlx::query(
        "UPDATE tarantula.agent_status_schedules SET status='revoked',revision=2,updated_at=clock_timestamp() WHERE schedule_id=$1",
    )
    .bind(&schedule_id)
    .execute(&database.migration)
    .await
    .unwrap();
    let revocation_sync = client.sync_pending(&store).await.unwrap();
    assert_eq!(revocation_sync.schedules_received, 1);
    assert!(
        run_due_tcp_statuses(
            &store,
            trusted_time(schedule_now + 60),
            EventOrigin::new([0x73; 16], 1).unwrap(),
        )
        .await
        .unwrap()
        .is_empty()
    );

    let (artifact_key, central_commit_id): (String, Vec<u8>) = sqlx::query_as(
        "SELECT artifact_key,central_commit_id FROM tarantula.agent_event_receipts WHERE organization_id=$1 AND event_id=$2",
    )
    .bind(&organization_id)
    .bind(decode_hex(&event.event_id))
    .fetch_one(&database.migration)
    .await
    .unwrap();
    assert_eq!(central_commit_id.len(), 16);
    let observed_status: String = sqlx::query_scalar(
        "SELECT observed_status FROM tarantula.assets WHERE organization_id=$1 AND id=$2",
    )
    .bind(&organization_id)
    .bind(&asset_id)
    .fetch_one(&database.migration)
    .await
    .unwrap();
    assert_eq!(observed_status, "reachable");

    let newer_event = store
        .enqueue(
            &AgentStatusEvent {
                asset_id: asset_id.clone(),
                status: ObservedStatus::Unreachable,
            }
            .encode()
            .unwrap(),
            now(),
            EventOrigin::new([0x73; 16], 1).unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(client.sync_pending(&store).await.unwrap().confirmed, 1);
    sqlx::query("SELECT tarantula.apply_agent_asset_status($1,$2,$3,$4,'reachable')")
        .bind(&agent_id)
        .bind(&organization_id)
        .bind(decode_hex(&event.event_id))
        .bind(&asset_id)
        .execute(&database.migration)
        .await
        .unwrap();
    let observed_status: String = sqlx::query_scalar(
        "SELECT observed_status FROM tarantula.assets WHERE organization_id=$1 AND id=$2",
    )
    .bind(&organization_id)
    .bind(&asset_id)
    .fetch_one(&database.migration)
    .await
    .unwrap();
    assert_eq!(observed_status, "unreachable");

    let opaque_event = store
        .enqueue(
            b"opaque agent telemetry",
            now(),
            EventOrigin::new([0x73; 16], 1).unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(client.sync_pending(&store).await.unwrap().confirmed, 1);
    let opaque_receipt: i64 = sqlx::query_scalar(
        "SELECT count(*) FROM tarantula.agent_event_receipts WHERE organization_id=$1 AND event_id=$2",
    )
    .bind(&organization_id)
    .bind(decode_hex(&opaque_event.event_id))
    .fetch_one(&database.migration)
    .await
    .unwrap();
    assert_eq!(opaque_receipt, 1);

    let unknown_asset_event = store
        .enqueue(
            &AgentStatusEvent {
                asset_id: "missing-asset".to_owned(),
                status: ObservedStatus::Reachable,
            }
            .encode()
            .unwrap(),
            now(),
            EventOrigin::new([0x73; 16], 1).unwrap(),
        )
        .await
        .unwrap();
    assert!(client.sync_pending(&store).await.is_err());
    assert!(
        store
            .pending()
            .await
            .unwrap()
            .iter()
            .any(|pending| pending.event_id == unknown_asset_event.event_id)
    );
    let receipt_count: i64 = sqlx::query_scalar(
        "SELECT count(*) FROM tarantula.agent_event_receipts WHERE organization_id=$1 AND event_id=$2",
    )
    .bind(&organization_id)
    .bind(decode_hex(&unknown_asset_event.event_id))
    .fetch_one(&database.migration)
    .await
    .unwrap();
    assert_eq!(receipt_count, 0);

    let mut malformed_payload = b"TARANTULA_AGENT_STATUS_V1\n".to_vec();
    malformed_payload.extend_from_slice(br#"{"asset_id":"asset-123","status":"unknown"}"#);
    let malformed_event = store
        .enqueue(
            &malformed_payload,
            now(),
            EventOrigin::new([0x73; 16], 1).unwrap(),
        )
        .await
        .unwrap();
    assert!(client.sync_pending(&store).await.is_err());
    let malformed_receipt: i64 = sqlx::query_scalar(
        "SELECT count(*) FROM tarantula.agent_event_receipts WHERE organization_id=$1 AND event_id=$2",
    )
    .bind(&organization_id)
    .bind(decode_hex(&malformed_event.event_id))
    .fetch_one(&database.migration)
    .await
    .unwrap();
    assert_eq!(malformed_receipt, 0);
    assert_ne!(event.event_id, newer_event.event_id);
    let stored = artifacts
        .read_event(&artifact_key, &event.payload_hash)
        .unwrap();
    assert_eq!(stored.payload.as_slice(), payload.as_slice());
    assert_eq!(stored.boot_id, [0x73; 16]);

    let unknown_identity = ClientTlsIdentity::from_pem(
        std::fs::read(scratch.path().join("unknown.pem")).unwrap(),
        Zeroizing::new(std::fs::read(scratch.path().join("unknown.key")).unwrap()),
    )
    .unwrap();
    let mut unknown = AgentSyncClient::connect_mtls_with_identity(
        &format!("https://127.0.0.1:{}", address.port()),
        &ca,
        "localhost",
        &unknown_identity,
        [0x41; 16],
        [0x42; 16],
    )
    .await
    .unwrap();
    let unknown_store = OrganizationStore::open(
        &local_root,
        OrganizationId::new(organization_id.clone()).unwrap(),
        Zeroizing::new([0x28; 32]),
    )
    .await
    .unwrap();
    unknown_store
        .enqueue(
            b"must stay pending",
            now(),
            EventOrigin::new([0x42; 16], 7).unwrap(),
        )
        .await
        .unwrap();
    assert!(unknown.sync_pending(&unknown_store).await.is_err());
    assert_eq!(unknown_store.pending().await.unwrap().len(), 3);

    let tls = client_identity.client_tls_config(&ca, "localhost").unwrap();
    let channel =
        tonic::transport::Endpoint::from_shared(format!("https://127.0.0.1:{}", address.port()))
            .unwrap()
            .tls_config(tls)
            .unwrap()
            .connect()
            .await
            .unwrap();
    let mut raw_client = AgentSessionClient::new(channel);
    let (sender, receiver) = mpsc::channel(4);
    sender
        .send(AgentFrame {
            body: Some(agent_frame::Body::Hello(AgentHello {
                protocol_major: 1,
                protocol_minor: 0,
                agent_instance_id: agent_id.clone(),
                boot_id: vec![0x73; 16],
                pending: Vec::new(),
                organizations: vec![organization_id.as_bytes().to_vec()],
                enrollment_token: Vec::new(),
            })),
        })
        .await
        .unwrap();
    let mut stream = raw_client
        .stream_session(tonic::Request::new(
            tokio_stream::wrappers::ReceiverStream::new(receiver),
        ))
        .await
        .unwrap()
        .into_inner();
    assert!(matches!(
        stream.message().await.unwrap().unwrap().body,
        Some(server_frame::Body::Accepted(_))
    ));
    sqlx::query("UPDATE tarantula.agent_organization_bindings SET status='revoked',revision=revision+1,revoked_at=clock_timestamp() WHERE agent_instance_id=$1 AND organization_id=$2")
        .bind(&agent_id)
        .bind(&organization_id)
        .execute(&database.migration)
        .await
        .unwrap();
    let revoked_pending = store
        .enqueue(
            &AgentStatusEvent {
                asset_id: asset_id.clone(),
                status: ObservedStatus::Reachable,
            }
            .encode()
            .unwrap(),
            now(),
            EventOrigin::new([0x73; 16], 1).unwrap(),
        )
        .await
        .unwrap();
    let wire_event = store
        .pending()
        .await
        .unwrap()
        .into_iter()
        .find(|pending| pending.event_id == revoked_pending.event_id)
        .unwrap()
        .to_protocol_event()
        .unwrap();
    sender
        .send(AgentFrame {
            body: Some(agent_frame::Body::Event(wire_event)),
        })
        .await
        .unwrap();
    assert!(
        matches!(
            stream.message().await.unwrap().unwrap().body,
            Some(server_frame::Body::Rejected(rejection))
                if rejection.code == SessionErrorCode::SessionErrorBindingRevoked as i32
        ),
        "revocation blocks the next event on an open session"
    );
    let revoked_receipts: i64 = sqlx::query_scalar(
        "SELECT count(*) FROM tarantula.agent_event_receipts WHERE organization_id=$1 AND event_id=$2",
    )
    .bind(&organization_id)
    .bind(decode_hex(&revoked_pending.event_id))
    .fetch_one(&database.migration)
    .await
    .unwrap();
    assert_eq!(
        revoked_receipts, 0,
        "revoked binding cannot commit an event"
    );
    assert!(
        store
            .pending()
            .await
            .unwrap()
            .iter()
            .any(|pending| pending.event_id == revoked_pending.event_id)
    );
    sqlx::query("UPDATE tarantula.agent_identities SET session_epoch=session_epoch+1 WHERE agent_instance_id=$1")
        .bind(&agent_id)
        .execute(&database.migration)
        .await
        .unwrap();
    sender
        .send(AgentFrame {
            body: Some(agent_frame::Body::Heartbeat(AgentHeartbeat {
                boot_id: vec![0x73; 16],
                sequence: 1,
            })),
        })
        .await
        .unwrap();
    // 02-T12 (DEC-124): o encerramento e uma rejeicao tipada (sessao substituida, repetivel), seguida
    // do fim do fluxo, e nao mais um erro gRPC opaco.
    assert!(
        matches!(
            stream.message().await.unwrap().unwrap().body,
            Some(server_frame::Body::Rejected(rejection))
                if rejection.code == SessionErrorCode::SessionErrorSuperseded as i32
                    && rejection.retryable
        ),
        "a stale session epoch terminates the next frame on an open session"
    );
    assert!(stream.message().await.unwrap().is_none());
    drop(sender);
    sqlx::query("UPDATE tarantula.agent_identities SET status='revoked',revoked_at=clock_timestamp() WHERE agent_instance_id=$1")
        .bind(&agent_id)
        .execute(&database.migration)
        .await
        .unwrap();
    let mut revoked_identity_client = AgentSyncClient::connect_mtls_with_identity(
        &format!("https://127.0.0.1:{}", address.port()),
        &ca,
        "localhost",
        &client_identity,
        agent_id.clone().try_into().unwrap(),
        [0x73; 16],
    )
    .await
    .unwrap();
    assert!(revoked_identity_client.sync_pending(&store).await.is_err());

    let _ = shutdown_tx.send(());
    server.await.unwrap().unwrap();

    let restarted_reservation = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let restarted_address = restarted_reservation.local_addr().unwrap();
    drop(restarted_reservation);
    let mut restarted_server = spawn_server_child(scratch.path(), restarted_address);
    wait_for_server_child(&mut restarted_server, restarted_address).await;
    let mut after_restart = AgentSyncClient::connect_mtls_with_identity(
        &format!("https://127.0.0.1:{}", restarted_address.port()),
        &ca,
        "localhost",
        &client_identity,
        agent_id.clone().try_into().unwrap(),
        [0x74; 16],
    )
    .await
    .unwrap();
    assert!(after_restart.sync_pending(&store).await.is_err());
    assert!(
        store
            .pending()
            .await
            .unwrap()
            .iter()
            .any(|pending| pending.event_id == revoked_pending.event_id)
    );
    let receipts_after_restart: i64 = sqlx::query_scalar(
        "SELECT count(*) FROM tarantula.agent_event_receipts WHERE organization_id=$1 AND event_id=$2",
    )
    .bind(&organization_id)
    .bind(decode_hex(&revoked_pending.event_id))
    .fetch_one(&database.migration)
    .await
    .unwrap();
    assert_eq!(receipts_after_restart, 0);
    restarted_server.terminate();

    let _ = database.migration.close().await;
    let _ = database.runtime.close().await;
}

fn decode_hex(value: &str) -> Vec<u8> {
    value
        .as_bytes()
        .chunks_exact(2)
        .map(|pair| u8::from_str_radix(std::str::from_utf8(pair).unwrap(), 16).unwrap())
        .collect()
}

fn encode_hex(value: &[u8]) -> String {
    value.iter().map(|byte| format!("{byte:02x}")).collect()
}
