//! 03-T17: the optional Git export of the sanitized configuration versions (DEC-037, DEC-044, P-31).
//! What this proves, against the real database, the real artifact storage and the real `git` binary:
//! the repository gets one commit per sanitized version at a deterministic path made of identifiers,
//! never the raw or normalized text; the export is idempotent after a crash between the push and the
//! database; a remote that is down backs off and recovers without touching the central backup; a
//! rewritten remote history stops the export (never a force); a version that looks like it still holds
//! a secret is refused and the others go on; a hostile name or URL cannot choose a path or an
//! argument; organizations and destinations do not mix; a missing `git` is visible, not fatal; the
//! credential never leaves the vault; and the version stays held until it is exported.
//!
//! The remote REAL is never contacted: every remote is a bare repository in a temporary directory
//! reached by `file://` (the exporter is built with `allow_file_protocol` here and nowhere else).

mod common;
mod org_fixture;

use std::{
    collections::BTreeMap,
    path::{Path, PathBuf},
    process::Command,
    sync::Arc,
    time::Duration,
};

use axum::{Router, http::StatusCode};
use org_fixture::{Env, Person, call_on, key};
use ring::digest::{SHA256, digest};
use serde_json::{Value, json};
use sqlx::PgPool;
use tarantula_contracts::artifact::{
    UploadBlock, UploadFinalize, UploadFrame, UploadOpen, UploadResult, upload_frame, upload_result,
};
use tarantula_server::{
    artifact_service::{ArtifactConfig, ArtifactGrpc, Representation, TicketRequest, issue_ticket},
    artifact_store::{ArtifactBackend, LocalBackend},
    config_ingest::{Collected, CollectionReport, CollectionResult, Outcome, ingest},
    credential_profiles::CredentialVault,
    git_export::{
        ExportError, ExporterOptions, Fault, GitExporter, RunStatus,
        process::{GitBinary, Limits},
    },
    http::{AppState, router},
    pki::PkiMode,
    retention::{Origin, RunOptions, run_organization},
};
use tonic::Status;

const BLOCK: u32 = 4096;
const SECRET: &str = "S3cr3t-Pa55w0rd-t17-marker";
const DAY: i64 = 86_400;

fn sha(data: &[u8]) -> [u8; 32] {
    digest(&SHA256, data).as_ref().try_into().unwrap()
}

fn base() -> i64 {
    common::now() as i64 - 120 * DAY
}

struct Doc {
    raw: Vec<u8>,
    normalized: Vec<u8>,
    sanitized: Vec<u8>,
}

/// The three representations of a configuration: only the sanitized one is fit for a repository.
fn doc(variant: &str) -> Doc {
    Doc {
        raw: format!("\x1b[0mhostname sw-{variant}\r\nenable secret {SECRET}\r\nend\r\n")
            .into_bytes(),
        normalized: format!("hostname sw-{variant}\nenable secret {SECRET}\nend\n").into_bytes(),
        sanitized: format!("hostname sw-{variant}\nenable secret <redacted>\nend\n").into_bytes(),
    }
}

fn file_url(path: &Path) -> String {
    let text = path.to_string_lossy().replace('\\', "/");
    if text.starts_with('/') {
        format!("file://{text}")
    } else {
        format!("file:///{text}")
    }
}

/// Runs the real `git` for the checks of the tests (never for the exporter itself).
fn git(dir: &Path, args: &[&str]) -> (bool, String) {
    let output = Command::new("git")
        .arg("-C")
        .arg(dir)
        .args([
            "-c",
            "user.name=Fixture",
            "-c",
            "user.email=fixture@example.net",
        ])
        .args(args)
        .output()
        .expect("git runs");
    (
        output.status.success(),
        String::from_utf8_lossy(&output.stdout).trim().to_owned(),
    )
}

fn git_ok(dir: &Path, args: &[&str]) -> String {
    let (ok, out) = git(dir, args);
    assert!(ok, "git {args:?} failed in {}", dir.display());
    out
}

struct Remote {
    _root: tempfile::TempDir,
    bare: PathBuf,
}

impl Remote {
    fn new() -> Self {
        let root = tempfile::tempdir().unwrap();
        let bare = root.path().join("remote.git");
        git_ok(
            root.path(),
            &[
                "init",
                "--bare",
                "--quiet",
                "-b",
                "main",
                bare.to_str().unwrap(),
            ],
        );
        Self { _root: root, bare }
    }

    fn url(&self) -> String {
        file_url(&self.bare)
    }

    fn tip(&self, branch: &str) -> Option<String> {
        let (ok, out) = git(
            &self.bare,
            &[
                "rev-parse",
                "--verify",
                "--quiet",
                &format!("refs/heads/{branch}"),
            ],
        );
        (ok && !out.is_empty()).then_some(out)
    }

    fn count(&self, branch: &str) -> usize {
        git_ok(
            &self.bare,
            &["rev-list", "--count", &format!("refs/heads/{branch}")],
        )
        .parse()
        .unwrap()
    }

    fn files(&self, branch: &str) -> Vec<String> {
        git_ok(
            &self.bare,
            &[
                "ls-tree",
                "-r",
                "--name-only",
                &format!("refs/heads/{branch}"),
            ],
        )
        .lines()
        .map(str::to_owned)
        .collect()
    }

    fn show(&self, branch: &str, path: &str) -> String {
        git_ok(
            &self.bare,
            &["show", &format!("refs/heads/{branch}:{path}")],
        )
    }

    /// Everything the repository holds, every commit message and every patch, as one text.
    fn everything(&self) -> String {
        let (_, out) = git(&self.bare, &["log", "--all", "-p", "--format=fuller"]);
        out
    }
}

struct Lab {
    env: Env,
    org: String,
    other_org: String,
    agent: Vec<u8>,
    other_agent: Vec<u8>,
    model: [u8; 32],
    admin: Person,
    operator: Person,
    reader: Person,
    other_admin: Person,
    work: tempfile::TempDir,
    _artifacts: tempfile::TempDir,
    backend: Arc<dyn ArtifactBackend>,
    grpc: ArtifactGrpc,
    config: ArtifactConfig,
    exporter: Arc<GitExporter>,
    app: Router,
    _gate: Box<dyn std::any::Any + Send>,
}

/// A cycle of the scheduler works on EVERY destination of the database, so the test of the cycle runs
/// alone (write side); the others share the read side.
static GATE: tokio::sync::RwLock<()> = tokio::sync::RwLock::const_new(());

impl Lab {
    async fn new() -> Option<Self> {
        Self::build(Box::new(GATE.read().await)).await
    }

    async fn exclusive() -> Option<Self> {
        Self::build(Box::new(GATE.write().await)).await
    }

    fn options(work: &Path) -> ExporterOptions {
        ExporterOptions {
            work_root: work.to_path_buf(),
            allow_file_protocol: true,
            limits: Limits {
                network_timeout: Duration::from_secs(60),
                local_timeout: Duration::from_secs(30),
                max_output: 1 << 20,
            },
            ..ExporterOptions::default()
        }
    }

    async fn build(gate: Box<dyn std::any::Any + Send>) -> Option<Self> {
        let env = Env::new().await?;
        common::assert_rls_forced(&env.db.migration).await;
        let org = env.org("git-a").await;
        let other_org = env.org("git-b").await;
        let agent = env.agent(&org).await;
        let other_agent = env.agent(&other_org).await;
        let model = publish_model(&env).await;
        let admin = env
            .person("git-admin", Some((&org, "organization_administrator")))
            .await;
        let operator = env.person("git-operator", Some((&org, "operator"))).await;
        let reader = env.person("git-reader", Some((&org, "reader"))).await;
        let other_admin = env
            .person(
                "git-other-admin",
                Some((&other_org, "organization_administrator")),
            )
            .await;
        let artifacts = tempfile::tempdir().unwrap();
        let backend: Arc<dyn ArtifactBackend> =
            Arc::new(LocalBackend::open(artifacts.path().join("artifacts"), &[0x5A; 32]).unwrap());
        let config = ArtifactConfig {
            block_size: BLOCK,
            max_artifact_bytes: 64 * 1024,
            frame_timeout: Duration::from_secs(2),
            ..ArtifactConfig::default()
        };
        let grpc = ArtifactGrpc::new(
            env.db.runtime.clone(),
            backend.clone(),
            PkiMode::External,
            config.clone(),
        );
        let work = tempfile::tempdir().unwrap();
        let vault = Arc::new(CredentialVault::new(&common::CREDENTIAL_KEY).unwrap());
        let exporter = Arc::new(
            GitExporter::new(
                env.db.runtime.clone(),
                backend.clone(),
                Some(vault),
                Self::options(work.path()),
            )
            .unwrap(),
        );
        let app = router(
            AppState::with_totp_key(env.db.runtime.clone(), common::TOTP_KEY)
                .with_artifact_backend(backend.clone())
                .with_git_exporter(exporter.clone()),
        );
        Some(Self {
            env,
            org,
            other_org,
            agent,
            other_agent,
            model,
            admin,
            operator,
            reader,
            other_admin,
            work,
            _artifacts: artifacts,
            backend,
            grpc,
            config,
            exporter,
            app,
            _gate: gate,
        })
    }

    fn pool(&self) -> &PgPool {
        &self.env.db.runtime
    }

    fn exporter_with(&self, adjust: impl FnOnce(&mut ExporterOptions)) -> Arc<GitExporter> {
        let mut options = Self::options(self.work.path());
        adjust(&mut options);
        let vault = Arc::new(CredentialVault::new(&common::CREDENTIAL_KEY).unwrap());
        Arc::new(
            GitExporter::new(
                self.pool().clone(),
                self.backend.clone(),
                Some(vault),
                options,
            )
            .unwrap(),
        )
    }

    // ---- the central side: versions, as the real upload and ingestion make them ----

    async fn upload(&self, org: &str, asset: &str, representation: Representation, content: &[u8]) {
        let agent = if org == self.org {
            &self.agent
        } else {
            &self.other_agent
        };
        let ticket = issue_ticket(
            self.pool(),
            &self.config,
            &TicketRequest {
                agent_id: agent,
                organization_id: org,
                asset_id: Some(asset),
                representation,
                sha256: sha(content),
                size: content.len() as u64,
            },
        )
        .await
        .expect("ticket");
        if ticket.already_committed {
            return;
        }
        let mut frames = vec![UploadFrame {
            body: Some(upload_frame::Body::Open(UploadOpen {
                organization_id: org.as_bytes().to_vec(),
                ticket: ticket.token[..].to_vec(),
            })),
        }];
        for (index, block) in content.chunks(BLOCK as usize).enumerate() {
            frames.push(UploadFrame {
                body: Some(upload_frame::Body::Block(UploadBlock {
                    index: index as u64,
                    data: block.to_vec(),
                    sha256: sha(block).to_vec(),
                })),
            });
        }
        frames.push(UploadFrame {
            body: Some(upload_frame::Body::Finalize(UploadFinalize {
                total_blocks: content.len().div_ceil(BLOCK as usize) as u64,
                total_size: content.len() as u64,
                sha256: sha(content).to_vec(),
            })),
        });
        let result: UploadResult = self
            .grpc
            .upload_frames(
                agent,
                tokio_stream::iter(frames.into_iter().map(Ok::<_, Status>)),
            )
            .await;
        assert!(
            matches!(result.body, Some(upload_result::Body::Committed(_))),
            "the upload must commit: {result:?}"
        );
    }

    /// A new version of `asset` in `org` with the given three representations; returns its id.
    async fn version_in(&self, org: &str, asset: &str, doc: &Doc, index: i64) -> Vec<u8> {
        self.upload(org, asset, Representation::Raw, &doc.raw).await;
        self.upload(org, asset, Representation::Normalized, &doc.normalized)
            .await;
        self.upload(org, asset, Representation::Sanitized, &doc.sanitized)
            .await;
        let collected = Collected {
            model_sha256: self.model,
            raw_sha256: sha(&doc.raw),
            normalized_sha256: sha(&doc.normalized),
            sanitized_sha256: sha(&doc.sanitized),
            facts: BTreeMap::new(),
        };
        let agent = if org == self.org {
            &self.agent
        } else {
            &self.other_agent
        };
        let report = CollectionReport {
            organization_id: org.to_owned(),
            asset_id: asset.to_owned(),
            report_id: format!("r-{}", common::random_hex()),
            agent_id: agent.clone().try_into().unwrap(),
            job_id: None,
            observed_at_unix_seconds: base() + index * 3600,
            duration_ms: Some(10),
            result: CollectionResult::Succeeded(collected),
        };
        let mut tx = self.pool().begin().await.expect("transaction");
        sqlx::query("SELECT set_config('tarantula.organization_id',$1,true)")
            .bind(org)
            .execute(&mut *tx)
            .await
            .expect("organization context");
        let done = ingest(&mut tx, &report).await.expect("ingest");
        tx.commit().await.expect("commit");
        assert_eq!(done.outcome, Outcome::Changed);
        done.version_id.expect("version").to_vec()
    }

    async fn version(&self, asset: &str, variant: &str, index: i64) -> Vec<u8> {
        self.version_in(&self.org.clone(), asset, &doc(variant), index)
            .await
    }

    async fn asset(&self) -> String {
        self.env.asset(&self.org, "active", &[]).await
    }

    // ---- the destinations ----

    /// A destination inserted by the owner (the API path has its own tests), already on.
    async fn destination_in(
        &self,
        org: &str,
        url: &str,
        branch: &str,
        base_dir: &str,
        enabled: bool,
    ) -> String {
        let mut tx = self.env.owner().await;
        let id: String = sqlx::query_scalar(
            "INSERT INTO tarantula.git_destinations(organization_id,name,enabled,url,branch,base_dir,author_name,author_email) VALUES ($1,$2,$3,$4,$5,$6,'Tarantula Backup','backup@example.net') RETURNING id",
        )
        .bind(org)
        .bind(format!("dest-{}", common::random_hex()))
        .bind(enabled)
        .bind(url)
        .bind(branch)
        .bind(base_dir)
        .fetch_one(&mut *tx)
        .await
        .expect("destination fixture");
        tx.commit().await.expect("commit destination");
        id
    }

    async fn destination(&self, remote: &Remote) -> String {
        self.destination_in(&self.org.clone(), &remote.url(), "main", "", true)
            .await
    }

    async fn run(&self, destination: &str) -> tarantula_server::git_export::RunReport {
        self.exporter
            .run_destination(&self.org, destination)
            .await
            .expect("run")
    }

    async fn status(&self, destination: &str) -> Status17 {
        let mut tx = self.env.owner().await;
        let row = sqlx::query_as::<_, (String, i32, Option<i64>, Option<i64>, Option<String>, Option<String>, bool)>(
            "SELECT state,attempts,floor(extract(epoch FROM next_attempt_at))::bigint,floor(extract(epoch FROM last_attempt_at))::bigint,last_error_code,last_exported_sha,diverged_at IS NOT NULL FROM tarantula.git_destination_status WHERE destination_id=$1",
        )
        .bind(destination)
        .fetch_one(&mut *tx)
        .await
        .expect("status");
        tx.commit().await.expect("commit");
        Status17 {
            state: row.0,
            attempts: row.1,
            next_attempt: row.2,
            last_attempt: row.3,
            error: row.4,
            last_sha: row.5,
            diverged: row.6,
        }
    }

    async fn items(&self, destination: &str) -> Vec<(String, Option<String>, Option<String>, i32)> {
        let mut tx = self.env.owner().await;
        let rows = sqlx::query_as::<_, (String, Option<String>, Option<String>, i32)>(
            "SELECT state,error_code,commit_sha,attempts FROM tarantula.git_export_items WHERE destination_id=$1 ORDER BY seq",
        )
        .bind(destination)
        .fetch_all(&mut *tx)
        .await
        .expect("items");
        tx.commit().await.expect("commit");
        rows
    }

    async fn holds(&self, destination: &str) -> i64 {
        let mut tx = self.env.owner().await;
        let count = sqlx::query_scalar::<_, i64>(
            "SELECT count(*) FROM tarantula.config_version_references WHERE kind='git_export' AND ref_id LIKE $1",
        )
        .bind(format!("{destination}:%"))
        .fetch_one(&mut *tx)
        .await
        .expect("holds");
        tx.commit().await.expect("commit");
        count
    }

    async fn audit_actions(&self, org: &str) -> Vec<String> {
        self.env
            .audit(org)
            .await
            .into_iter()
            .map(|(action, _)| action)
            .collect()
    }
}

#[derive(Debug)]
struct Status17 {
    state: String,
    attempts: i32,
    next_attempt: Option<i64>,
    last_attempt: Option<i64>,
    error: Option<String>,
    last_sha: Option<String>,
    diverged: bool,
}

async fn publish_model(env: &Env) -> [u8; 32] {
    let id = format!("t17m-{}", common::random_hex());
    let document = format!(
        r#"{{"id":"{id}","identity":{{"family":"f","platform":"p","vendor":"v"}},"schema":"tarantula.model/v1"}}"#
    )
    .into_bytes();
    let mut tx = env.owner().await;
    sqlx::query("SELECT * FROM tarantula.publish_device_model_console($1, NULL)")
        .bind(&document)
        .execute(&mut *tx)
        .await
        .expect("publish a model");
    tx.commit().await.expect("commit the model");
    sha(&document)
}

fn git_present() -> bool {
    GitBinary::locate().is_available()
}

// -------------------------------------------------------------------------------------------------
// The export itself
// -------------------------------------------------------------------------------------------------

#[tokio::test]
async fn a_version_becomes_one_commit_with_the_sanitized_text_at_a_path_made_of_ids() {
    let Some(lab) = Lab::new().await else { return };
    assert!(git_present(), "this suite needs the system git");
    let remote = Remote::new();
    let destination = lab.destination(&remote).await;
    let asset = lab.asset().await;
    let site = lab.env.site(&lab.org).await;
    let mut tx = lab.env.owner().await;
    sqlx::query("UPDATE tarantula.assets SET site_id=$2 WHERE id=$1")
        .bind(&asset)
        .bind(&site)
        .execute(&mut *tx)
        .await
        .expect("site");
    tx.commit().await.unwrap();
    let first = lab.version(&asset, "one", 0).await;
    let second = lab.version(&asset, "two", 1).await;
    assert_eq!(
        lab.holds(&destination).await,
        0,
        "nothing is held before the destination looked at the versions"
    );

    let report = lab.run(&destination).await;
    assert_eq!(report.status, RunStatus::Done, "{report:?}");
    assert_eq!((report.queued, report.exported, report.refused), (2, 2, 0));

    // One commit per version, the second content at the deterministic path, the first one before it.
    let path = format!("{}/{site}/{asset}/configuration.txt", lab.org);
    assert_eq!(remote.count("main"), 2);
    assert_eq!(remote.files("main"), vec![path.clone()]);
    assert_eq!(
        remote.show("main", &path),
        String::from_utf8(doc("two").sanitized).unwrap().trim_end()
    );
    let log = git_ok(
        &remote.bare,
        &[
            "log",
            "--reverse",
            "--format=%an|%ae|%at|%cn|%ce|%ct|%s",
            "refs/heads/main",
        ],
    );
    let lines: Vec<&str> = log.lines().collect();
    assert_eq!(lines.len(), 2);
    let created: Vec<i64> = {
        let mut tx = lab.env.owner().await;
        let rows = sqlx::query_scalar::<_, i64>(
            "SELECT floor(extract(epoch FROM created_at))::bigint FROM tarantula.config_versions WHERE id=ANY($1) ORDER BY created_at",
        )
        .bind(vec![first.clone(), second.clone()])
        .fetch_all(&mut *tx)
        .await
        .unwrap();
        tx.commit().await.unwrap();
        rows
    };
    for (line, at) in lines.iter().zip(&created) {
        assert_eq!(
            *line,
            format!(
                "Tarantula Backup|backup@example.net|{at}|Tarantula Backup|backup@example.net|{at}|Configuration of asset {asset}"
            ),
            "author, committer and dates are the destination's and the version's, nothing of this machine"
        );
    }
    // The message names identifiers only; the repository holds the sanitized text and nothing else.
    let body = git_ok(
        &remote.bare,
        &["log", "-1", "--format=%B", "refs/heads/main"],
    );
    assert!(body.contains(&format!(
        "Tarantula-Version: {}",
        tarantula_device_model::hex(&second)
    )));
    assert!(body.contains(&format!("Tarantula-Organization: {}", lab.org)));
    let everything = remote.everything();
    assert!(
        !everything.contains(SECRET),
        "the raw or normalized text reached the repository"
    );
    assert!(
        !everything.contains('\u{1b}'),
        "the raw representation reached the repository"
    );

    // The status and the queue.
    let status = lab.status(&destination).await;
    assert_eq!(status.state, "ok");
    assert_eq!(status.attempts, 0);
    assert_eq!(status.last_sha.as_deref(), remote.tip("main").as_deref());
    let items = lab.items(&destination).await;
    assert_eq!(items.iter().filter(|item| item.0 == "exported").count(), 2);
    assert!(items.iter().all(|item| item.2.is_some()));
    assert_eq!(
        lab.holds(&destination).await,
        0,
        "an exported version is released"
    );
    assert!(
        lab.audit_actions(&lab.org)
            .await
            .contains(&"git_export.exported".to_owned())
    );

    // Nothing new: nothing happens, no commit, no network.
    let again = lab.run(&destination).await;
    assert_eq!(again.status, RunStatus::Idle);
    assert_eq!(remote.count("main"), 2);

    // The asset changes site: the file moves, it is not duplicated.
    let other_site = lab.env.site(&lab.org).await;
    let mut tx = lab.env.owner().await;
    sqlx::query("UPDATE tarantula.assets SET site_id=$2 WHERE id=$1")
        .bind(&asset)
        .bind(&other_site)
        .execute(&mut *tx)
        .await
        .expect("move");
    tx.commit().await.unwrap();
    lab.version(&asset, "three", 2).await;
    assert_eq!(lab.run(&destination).await.status, RunStatus::Done);
    assert_eq!(
        remote.files("main"),
        vec![format!(
            "{}/{other_site}/{asset}/configuration.txt",
            lab.org
        )]
    );
    assert_eq!(remote.count("main"), 3);
}

#[tokio::test]
async fn an_identical_sanitized_text_makes_no_second_commit() {
    let Some(lab) = Lab::new().await else { return };
    let remote = Remote::new();
    let destination = lab.destination(&remote).await;
    let asset = lab.asset().await;
    // Same sanitized text, different secret: two versions (the normalized text differs), one commit.
    let mut changed = doc("same");
    changed.raw =
        format!("hostname sw-same\r\nenable secret {SECRET}-other\r\nend\r\n").into_bytes();
    changed.normalized =
        format!("hostname sw-same\nenable secret {SECRET}-other\nend\n").into_bytes();
    lab.version_in(&lab.org.clone(), &asset, &doc("same"), 0)
        .await;
    lab.version_in(&lab.org.clone(), &asset, &changed, 1).await;
    let report = lab.run(&destination).await;
    assert_eq!((report.exported, report.unchanged), (1, 1), "{report:?}");
    assert_eq!(remote.count("main"), 1);
    let states: Vec<String> = lab
        .items(&destination)
        .await
        .into_iter()
        .map(|item| item.0)
        .collect();
    assert_eq!(states, vec!["exported", "unchanged"]);
    assert_eq!(lab.holds(&destination).await, 0);
}

#[tokio::test]
async fn a_destination_that_is_off_is_not_touched() {
    let Some(lab) = Lab::new().await else { return };
    let remote = Remote::new();
    let destination = lab
        .destination_in(&lab.org.clone(), &remote.url(), "main", "", false)
        .await;
    let asset = lab.asset().await;
    lab.version(&asset, "off", 0).await;
    let report = lab.run(&destination).await;
    assert_eq!(report.status, RunStatus::Disabled);
    assert_eq!(remote.tip("main"), None, "nothing was pushed");
    assert!(
        lab.items(&destination).await.is_empty(),
        "nothing was queued"
    );
    assert_eq!(lab.holds(&destination).await, 0);
    // It is not even listed as due.
    let due: Vec<String> =
        sqlx::query_scalar("SELECT r_destination_id FROM tarantula.git_export_due(1000)")
            .fetch_all(lab.pool())
            .await
            .unwrap();
    assert!(!due.contains(&destination));
}

#[tokio::test]
async fn a_crash_between_the_push_and_the_database_does_not_duplicate_commits() {
    let Some(lab) = Lab::new().await else { return };
    let remote = Remote::new();
    let destination = lab.destination(&remote).await;
    let asset = lab.asset().await;
    lab.version(&asset, "a", 0).await;
    lab.version(&asset, "b", 1).await;
    let crashing = lab.exporter_with(|options| options.fault = Fault::CrashAfterPush);
    let crash = crashing.run_destination(&lab.org, &destination).await;
    assert_eq!(crash, Err(ExportError::Injected));
    // The remote has the commits; the database does not know.
    assert_eq!(remote.count("main"), 2);
    let tip = remote.tip("main").unwrap();
    assert!(
        lab.items(&destination)
            .await
            .iter()
            .all(|item| item.0 == "pending")
    );
    assert_eq!(lab.status(&destination).await.last_sha, None);
    assert_eq!(
        lab.holds(&destination).await,
        2,
        "still held: the export is not recorded"
    );

    // The next run finds them on the remote by their trailer and records them: no third commit.
    let report = lab.run(&destination).await;
    assert_eq!(report.status, RunStatus::Done, "{report:?}");
    assert_eq!(report.exported, 2);
    assert_eq!(remote.count("main"), 2, "the retry committed again");
    assert_eq!(remote.tip("main").unwrap(), tip);
    let items = lab.items(&destination).await;
    assert!(
        items
            .iter()
            .all(|item| item.0 == "exported" && item.2.is_some())
    );
    assert_eq!(
        lab.status(&destination).await.last_sha.as_deref(),
        Some(tip.as_str())
    );
    assert_eq!(lab.holds(&destination).await, 0);
}

#[tokio::test]
async fn a_remote_that_is_down_backs_off_and_the_central_backup_does_not_care() {
    let Some(lab) = Lab::new().await else { return };
    let remote = Remote::new();
    let destination = lab.destination(&remote).await;
    let asset = lab.asset().await;
    let first = lab.version(&asset, "a", 0).await;
    let hidden = remote.bare.with_extension("away");
    std::fs::rename(&remote.bare, &hidden).unwrap();

    let failed = lab.run(&destination).await;
    assert_eq!(failed.status, RunStatus::Failed);
    assert_eq!(failed.error_code, Some("remote_unreachable"));
    let first_status = lab.status(&destination).await;
    assert_eq!(
        (first_status.state.as_str(), first_status.attempts),
        ("retrying", 1)
    );
    assert_eq!(first_status.error.as_deref(), Some("remote_unreachable"));
    let delay_one = first_status.next_attempt.unwrap() - first_status.last_attempt.unwrap();
    assert!((14..=31).contains(&delay_one), "first backoff {delay_one}");
    // The scheduler does not offer it until the backoff is over.
    let due: Vec<String> =
        sqlx::query_scalar("SELECT r_destination_id FROM tarantula.git_export_due(1000)")
            .fetch_all(lab.pool())
            .await
            .unwrap();
    assert!(!due.contains(&destination));
    // A second failure waits longer.
    assert_eq!(lab.run(&destination).await.status, RunStatus::Failed);
    let second_status = lab.status(&destination).await;
    assert_eq!(second_status.attempts, 2);
    let delay_two = second_status.next_attempt.unwrap() - second_status.last_attempt.unwrap();
    assert!(
        (29..=61).contains(&delay_two) && delay_two >= delay_one,
        "second backoff {delay_two}"
    );

    // The central side never waited: a new version is ingested, held and readable while the remote is away.
    let second = lab.version(&asset, "b", 1).await;
    assert_ne!(first, second);
    let central: i64 = {
        let mut tx = lab.env.owner().await;
        let count = sqlx::query_scalar::<_, i64>(
            "SELECT count(*) FROM tarantula.config_versions WHERE asset_id=$1",
        )
        .bind(&asset)
        .fetch_one(&mut *tx)
        .await
        .unwrap();
        tx.commit().await.unwrap();
        count
    };
    assert_eq!(central, 2);
    // The next try (it fails too) still queues and holds what is new: the outage does not stop that.
    assert_eq!(lab.run(&destination).await.status, RunStatus::Failed);
    assert_eq!(lab.holds(&destination).await, 2, "held while pending");

    // The remote comes back: the queue drains in order and the status recovers.
    std::fs::rename(&hidden, &remote.bare).unwrap();
    let recovered = lab.run(&destination).await;
    assert_eq!(recovered.status, RunStatus::Done, "{recovered:?}");
    assert_eq!(remote.count("main"), 2);
    let status = lab.status(&destination).await;
    assert_eq!(
        (status.state.as_str(), status.attempts, status.error),
        ("ok", 0, None)
    );
    assert_eq!(lab.holds(&destination).await, 0);
    let actions = lab.audit_actions(&lab.org).await;
    assert_eq!(
        actions
            .iter()
            .filter(|action| *action == "git_export.failed")
            .count(),
        1,
        "a retry of the same failure is not audited again"
    );
}

#[tokio::test]
async fn a_version_waiting_for_its_export_survives_the_retention() {
    let Some(lab) = Lab::new().await else { return };
    let remote = Remote::new();
    let destination = lab.destination(&remote).await;
    let asset = lab.asset().await;
    let old = lab.version(&asset, "old", 0).await;
    lab.version(&asset, "newer", 1).await;
    let hidden = remote.bare.with_extension("away");
    std::fs::rename(&remote.bare, &hidden).unwrap();
    assert_eq!(lab.run(&destination).await.status, RunStatus::Failed);
    assert_eq!(lab.holds(&destination).await, 2);
    // Make both versions old and the policy strict: the retention would take them.
    let mut tx = lab.env.owner().await;
    sqlx::query("ALTER TABLE tarantula.config_versions DISABLE TRIGGER config_versions_guard")
        .execute(&mut *tx)
        .await
        .unwrap();
    sqlx::query("UPDATE tarantula.config_versions SET created_at=clock_timestamp()-interval '200 days' WHERE asset_id=$1")
        .bind(&asset)
        .execute(&mut *tx)
        .await
        .unwrap();
    sqlx::query("ALTER TABLE tarantula.config_versions ENABLE TRIGGER config_versions_guard")
        .execute(&mut *tx)
        .await
        .unwrap();
    sqlx::query("INSERT INTO tarantula.retention_policies(organization_id,enabled,max_age_days) VALUES ($1,true,30)")
        .bind(&lab.org)
        .execute(&mut *tx)
        .await
        .unwrap();
    tx.commit().await.unwrap();
    let mut tx = lab.env.owner().await;
    sqlx::query("ALTER TABLE tarantula.retention_policies DISABLE TRIGGER USER")
        .execute(&mut *tx)
        .await
        .unwrap();
    sqlx::query("UPDATE tarantula.retention_policies SET updated_at=clock_timestamp()-interval '2 days' WHERE organization_id=$1")
        .bind(&lab.org)
        .execute(&mut *tx)
        .await
        .unwrap();
    sqlx::query("ALTER TABLE tarantula.retention_policies ENABLE TRIGGER USER")
        .execute(&mut *tx)
        .await
        .unwrap();
    tx.commit().await.unwrap();
    let held = run_organization(
        lab.pool(),
        &lab.backend,
        &lab.org,
        Origin::Manual,
        RunOptions::default(),
    )
    .await
    .expect("retention run");
    assert_eq!(
        held.versions, 0,
        "a version waiting for the Git export is never removed"
    );
    let exists = |id: Vec<u8>| {
        let pool = lab.env.db.migration.clone();
        async move {
            sqlx::query_scalar::<_, i64>(
                "SELECT count(*) FROM tarantula.config_versions WHERE id=$1",
            )
            .bind(id)
            .fetch_one(&pool)
            .await
            .unwrap()
                > 0
        }
    };
    assert!(exists(old.clone()).await);
    // Exported and released, the retention may take it as usual (the current version stays).
    std::fs::rename(&hidden, &remote.bare).unwrap();
    assert_eq!(lab.run(&destination).await.status, RunStatus::Done);
    assert_eq!(lab.holds(&destination).await, 0);
    let after = run_organization(
        lab.pool(),
        &lab.backend,
        &lab.org,
        Origin::Manual,
        RunOptions::default(),
    )
    .await
    .expect("retention run");
    assert_eq!(
        after.versions, 1,
        "the old version is removed once it is exported"
    );
    assert!(!exists(old).await);
    // The next run prunes the item of the version that is gone, and does not queue it again.
    let report = lab.run(&destination).await;
    assert_eq!(report.status, RunStatus::Idle);
    assert_eq!(lab.items(&destination).await.len(), 1);
}

#[tokio::test]
async fn a_rewritten_remote_stops_the_export_and_is_never_forced() {
    let Some(lab) = Lab::new().await else { return };
    let remote = Remote::new();
    let destination = lab.destination(&remote).await;
    let asset = lab.asset().await;
    lab.version(&asset, "a", 0).await;
    assert_eq!(lab.run(&destination).await.status, RunStatus::Done);
    let ours = remote.tip("main").unwrap();

    // Somebody replaces the history of the branch with something unrelated.
    let scratch = tempfile::tempdir().unwrap();
    git_ok(scratch.path(), &["init", "--quiet", "-b", "main"]);
    std::fs::write(scratch.path().join("README"), "a different history\n").unwrap();
    git_ok(scratch.path(), &["add", "README"]);
    git_ok(scratch.path(), &["commit", "--quiet", "-m", "elsewhere"]);
    git_ok(
        scratch.path(),
        &[
            "push",
            "--quiet",
            "--force",
            &remote.url(),
            "HEAD:refs/heads/main",
        ],
    );
    let foreign = remote.tip("main").unwrap();
    assert_ne!(foreign, ours);

    lab.version(&asset, "b", 1).await;
    let report = lab.run(&destination).await;
    assert_eq!(report.status, RunStatus::Failed);
    assert!(
        report.diverged && report.error_code == Some("diverged"),
        "{report:?}"
    );
    assert_eq!(
        remote.tip("main").unwrap(),
        foreign,
        "the remote is exactly as the other history left it"
    );
    assert_eq!(remote.count("main"), 1);
    let status = lab.status(&destination).await;
    assert_eq!(status.state, "diverged");
    assert!(status.diverged);
    assert_eq!(lab.items(&destination).await.last().unwrap().0, "pending");
    assert_eq!(
        lab.holds(&destination).await,
        1,
        "what was not exported stays held"
    );
    // A divergence does not retry by itself.
    let due: Vec<String> =
        sqlx::query_scalar("SELECT r_destination_id FROM tarantula.git_export_due(1000)")
            .fetch_all(lab.pool())
            .await
            .unwrap();
    assert!(!due.contains(&destination));
    assert!(
        lab.audit_actions(&lab.org)
            .await
            .contains(&"git_export.diverged".to_owned())
    );
    // And it stays stopped, however many times it is run.
    assert!(lab.run(&destination).await.diverged);
    assert_eq!(remote.tip("main").unwrap(), foreign);

    // A person looks at it and accepts the remote as it is: the export goes on ON TOP of it.
    let uri = format!(
        "/api/v1/organizations/{}/git-destinations/{destination}/acknowledge-divergence",
        lab.org
    );
    let (status_code, _, body) = call_on(
        &lab.app,
        "POST",
        &uri,
        Some(&lab.admin.token),
        &[],
        Value::Null,
    )
    .await;
    assert_eq!(status_code, StatusCode::OK, "{body}");
    assert_eq!(body["status"]["state"], "idle");
    assert_eq!(lab.run(&destination).await.status, RunStatus::Done);
    assert_eq!(remote.count("main"), 2);
    assert_eq!(
        git_ok(&remote.bare, &["rev-parse", "refs/heads/main~1"]),
        foreign
    );
    // Acknowledging what is not diverged is refused.
    let (again, _, _) = call_on(
        &lab.app,
        "POST",
        &uri,
        Some(&lab.admin.token),
        &[],
        Value::Null,
    )
    .await;
    assert_eq!(again, StatusCode::CONFLICT);
}

#[tokio::test]
async fn changing_where_the_history_goes_forgets_the_old_remote() {
    let Some(lab) = Lab::new().await else { return };
    let (first, second) = (Remote::new(), Remote::new());
    let destination = lab.destination(&first).await;
    let asset = lab.asset().await;
    lab.version(&asset, "a", 0).await;
    assert_eq!(lab.run(&destination).await.status, RunStatus::Done);
    assert!(lab.status(&destination).await.last_sha.is_some());
    // Pointed at another repository (through the API, as an administrator does): the commit pushed to
    // the old one says nothing about the new one, so it is forgotten instead of read as a divergence.
    let uri = format!(
        "/api/v1/organizations/{}/git-destinations/{destination}",
        lab.org
    );
    let (_, _, current) = call_on(
        &lab.app,
        "GET",
        &uri,
        Some(&lab.admin.token),
        &[],
        Value::Null,
    )
    .await;
    let (code, _, patched) = call_on(
        &lab.app,
        "PATCH",
        &uri,
        Some(&lab.admin.token),
        &[
            ("Idempotency-Key", &key()),
            ("If-Match", &format!("\"{}\"", current["revision"])),
        ],
        json!({"url": second.url()}),
    )
    .await;
    assert_eq!(code, StatusCode::OK, "{patched}");
    assert_eq!(patched["status"]["state"], "idle");
    assert!(patched["status"]["last_exported_commit"].is_null());
    lab.version(&asset, "b", 1).await;
    let report = lab.run(&destination).await;
    assert_eq!(report.status, RunStatus::Done, "{report:?}");
    assert_eq!((first.count("main"), second.count("main")), (1, 1));
}

#[tokio::test]
async fn a_branch_that_vanished_from_the_remote_is_a_divergence_too() {
    let Some(lab) = Lab::new().await else { return };
    let remote = Remote::new();
    let destination = lab.destination(&remote).await;
    let asset = lab.asset().await;
    lab.version(&asset, "a", 0).await;
    assert_eq!(lab.run(&destination).await.status, RunStatus::Done);
    git_ok(&remote.bare, &["update-ref", "-d", "refs/heads/main"]);
    lab.version(&asset, "b", 1).await;
    let report = lab.run(&destination).await;
    assert!(report.diverged, "{report:?}");
    assert_eq!(
        remote.tip("main"),
        None,
        "nothing was recreated behind the back of the administrator"
    );
}

#[tokio::test]
async fn a_text_that_still_looks_like_a_secret_is_refused_and_the_others_go_on() {
    let Some(lab) = Lab::new().await else { return };
    let remote = Remote::new();
    let destination = lab.destination(&remote).await;
    let leaky_asset = lab.asset().await;
    let clean_asset = lab.asset().await;
    let mut leaky = doc("leaky");
    leaky.sanitized = format!("hostname sw-leaky\nenable secret {SECRET}\nend\n").into_bytes();
    let refused = lab
        .version_in(&lab.org.clone(), &leaky_asset, &leaky, 0)
        .await;
    lab.version(&clean_asset, "clean", 1).await;
    let report = lab.run(&destination).await;
    assert_eq!(report.status, RunStatus::Done, "{report:?}");
    assert_eq!((report.exported, report.refused), (1, 1));
    assert!(
        !remote.everything().contains(SECRET),
        "the text with the secret reached the repository"
    );
    assert_eq!(remote.files("main").len(), 1);
    let items = lab.items(&destination).await;
    assert_eq!(items[0].0, "refused");
    assert_eq!(items[0].1.as_deref(), Some("secret_detected"));
    assert_eq!(
        lab.status(&destination).await.state,
        "ok",
        "a refused version is not a failure of the destination"
    );
    assert_eq!(
        lab.holds(&destination).await,
        0,
        "a refused version is released"
    );
    let audit = lab.env.audit(&lab.org).await;
    let refusal = audit
        .iter()
        .find(|(action, _)| action == "git_export.item_refused")
        .expect("audited");
    assert_eq!(
        refusal.1["version_id"],
        tarantula_device_model::hex(&refused)
    );
    assert!(!refusal.1.to_string().contains(SECRET));
    // The refused text is not in the status, the queue or the audit trail.
    let api = format!(
        "/api/v1/organizations/{}/git-destinations/{destination}",
        lab.org
    );
    let (_, _, shown) = call_on(
        &lab.app,
        "GET",
        &api,
        Some(&lab.admin.token),
        &[],
        Value::Null,
    )
    .await;
    assert_eq!(shown["status"]["refused"], 1);
    assert!(!shown.to_string().contains(SECRET));
}

#[tokio::test]
async fn the_name_of_an_asset_cannot_choose_the_path() {
    let Some(lab) = Lab::new().await else { return };
    let remote = Remote::new();
    let destination = lab
        .destination_in(&lab.org.clone(), &remote.url(), "main", "backups/net", true)
        .await;
    let asset = lab.asset().await;
    let mut tx = lab.env.owner().await;
    sqlx::query("UPDATE tarantula.assets SET display_name='../../etc/passwd' WHERE id=$1")
        .bind(&asset)
        .execute(&mut *tx)
        .await
        .expect("hostile names");
    tx.commit().await.unwrap();
    lab.version(&asset, "x", 0).await;
    assert_eq!(lab.run(&destination).await.status, RunStatus::Done);
    assert_eq!(
        remote.files("main"),
        vec![format!(
            "backups/net/{}/no-site/{asset}/configuration.txt",
            lab.org
        )]
    );
    assert!(!remote.everything().contains("etc/passwd"));
    // Nothing was written outside the working clone of this destination.
    let clone = lab
        .work
        .path()
        .join(&lab.org)
        .join(&destination)
        .join("repo");
    assert!(clone.join("backups").is_dir());
    assert!(!lab.work.path().join("etc").exists() && !lab.work.path().join("passwd").exists());
}

#[tokio::test]
async fn organizations_and_destinations_have_their_own_repository_and_working_clone() {
    let Some(lab) = Lab::exclusive().await else {
        return;
    };
    let (first, second, third) = (Remote::new(), Remote::new(), Remote::new());
    let org_b = lab.other_org.clone();
    let a1 = lab.destination(&first).await;
    let a2 = lab
        .destination_in(&lab.org.clone(), &second.url(), "other", "x", true)
        .await;
    let b1 = lab
        .destination_in(&org_b, &third.url(), "main", "", true)
        .await;
    let asset_a = lab.asset().await;
    let asset_b = lab.env.asset(&org_b, "active", &[]).await;
    lab.version(&asset_a, "alpha", 0).await;
    lab.version_in(&org_b, &asset_b, &doc("beta"), 0).await;

    let cycle = lab.exporter.run_cycle().await;
    assert!(cycle.destinations >= 3 && cycle.exported >= 3, "{cycle:?}");
    // Each repository holds its own organization only.
    assert_eq!(
        first.files("main"),
        vec![format!("{}/no-site/{asset_a}/configuration.txt", lab.org)]
    );
    assert_eq!(
        second.files("other"),
        vec![format!("x/{}/no-site/{asset_a}/configuration.txt", lab.org)]
    );
    assert_eq!(
        third.files("main"),
        vec![format!("{org_b}/no-site/{asset_b}/configuration.txt")]
    );
    for text in [first.everything(), second.everything()] {
        assert!(!text.contains(&asset_b) && !text.contains("sw-beta"));
    }
    assert!(!third.everything().contains(&asset_a) && !third.everything().contains("sw-alpha"));
    // Three working clones, one per destination.
    for (org, destination) in [(&lab.org, &a1), (&lab.org, &a2), (&org_b, &b1)] {
        assert!(
            lab.work
                .path()
                .join(org)
                .join(destination)
                .join("repo")
                .join(".git")
                .is_dir()
        );
    }

    // A destination is only reachable inside its own organization.
    let crossed = lab
        .exporter
        .run_destination(&org_b, &a1)
        .await
        .expect("run");
    assert_eq!(crossed.status, RunStatus::NotFound);
    let mut tx = lab.env.runtime_tx(&lab.other_admin, false, &org_b).await;
    let result = sqlx::query("SELECT tarantula.git_export_enqueue($1,$2,10)")
        .bind(&lab.org)
        .bind(&a1)
        .execute(&mut *tx)
        .await;
    assert!(
        matches!(&result, Err(sqlx::Error::Database(error)) if error.code().as_deref() == Some("PTA20")),
        "{result:?}"
    );
    drop(tx);
    let mut tx = lab.env.runtime_tx(&lab.other_admin, false, &org_b).await;
    let credential = sqlx::query("SELECT tarantula.git_export_credential($1,$2)")
        .bind(&lab.org)
        .bind(&a1)
        .execute(&mut *tx)
        .await;
    assert!(
        matches!(&credential, Err(sqlx::Error::Database(error)) if error.code().as_deref() == Some("PTA20")),
        "{credential:?}"
    );
}

#[tokio::test]
async fn the_installation_can_limit_the_hosts_an_organization_may_point_the_export_at() {
    let Some(lab) = Lab::new().await else { return };
    let limited = lab.exporter_with(|options| {
        options.allowed_hosts = Some(vec![
            "git.example.net".to_owned(),
            "*.corp.example.net".to_owned(),
        ]);
    });
    let app = router(
        AppState::with_totp_key(lab.pool().clone(), common::TOTP_KEY)
            .with_artifact_backend(lab.backend.clone())
            .with_git_exporter(limited.clone()),
    );
    let uri = format!("/api/v1/organizations/{}/git-destinations", lab.org);
    for (url, code) in [
        (
            "https://169.254.169.254/latest/meta-data/x.git",
            Some("host_not_allowed"),
        ),
        ("https://localhost/x.git", Some("host_not_allowed")),
        ("https://10.0.0.5:8080/x.git", Some("host_not_allowed")),
        (
            "https://git.example.net.evil.io/x.git",
            Some("host_not_allowed"),
        ),
        ("https://git.example.net/team/x.git", None),
    ] {
        let (status, _, body) = call_on(
            &app,
            "POST",
            &uri,
            Some(&lab.admin.token),
            &[("Idempotency-Key", &key())],
            json!({
                "name": format!("h-{}", common::random_hex()), "url": url, "branch": "main",
                "author_name": "Backup", "author_email": "backup@example.net", "credential_id": "none"
            }),
        )
        .await;
        assert_eq!(status, StatusCode::BAD_REQUEST, "{url}: {body}");
        assert_eq!(body["errors"]["url"].as_str(), code, "{url}: {body}");
    }
    // A row that got in some other way (or before the list existed) is refused when it runs, and so
    // is its test: nothing is contacted.
    let destination = lab
        .destination_in(
            &lab.org.clone(),
            "https://169.254.169.254/latest/x.git",
            "main",
            "",
            true,
        )
        .await;
    let asset = lab.asset().await;
    lab.version(&asset, "a", 0).await;
    let report = limited
        .run_destination(&lab.org, &destination)
        .await
        .expect("run");
    assert_eq!(
        (report.status, report.error_code),
        (RunStatus::Failed, Some("host_not_allowed"))
    );
    let tested = limited
        .test_destination(&lab.org, &destination)
        .await
        .unwrap()
        .unwrap();
    assert_eq!(tested.error_code, Some("host_not_allowed"));
}

#[tokio::test]
async fn a_missing_git_is_visible_and_blocks_nothing_else() {
    let Some(lab) = Lab::new().await else { return };
    let remote = Remote::new();
    let destination = lab.destination(&remote).await;
    let asset = lab.asset().await;
    let without = lab.exporter_with(|options| options.git = GitBinary::missing());
    assert!(!without.git_available());
    lab.version(&asset, "a", 0).await;
    let report = without
        .run_destination(&lab.org, &destination)
        .await
        .expect("run");
    assert_eq!(report.status, RunStatus::Failed);
    assert_eq!(report.error_code, Some("git_unavailable"));
    let status = lab.status(&destination).await;
    assert_eq!(status.state, "git_unavailable");
    // The central side kept working: a second version is ingested.
    lab.version(&asset, "b", 1).await;
    // The API says so, and the test of the connection too.
    let app = router(
        AppState::with_totp_key(lab.pool().clone(), common::TOTP_KEY)
            .with_artifact_backend(lab.backend.clone())
            .with_git_exporter(without.clone()),
    );
    let (code, _, listed) = call_on(
        &app,
        "GET",
        &format!("/api/v1/organizations/{}/git-destinations", lab.org),
        Some(&lab.admin.token),
        &[],
        Value::Null,
    )
    .await;
    assert_eq!(code, StatusCode::OK);
    assert_eq!(listed["git_available"], false);
    let tested = without
        .test_destination(&lab.org, &destination)
        .await
        .unwrap()
        .unwrap();
    assert!(!tested.ok && tested.error_code == Some("git_unavailable"));
    // With git back the same queue drains.
    assert_eq!(lab.run(&destination).await.status, RunStatus::Done);
    assert_eq!(remote.count("main"), 2);
}

#[tokio::test]
async fn a_hostile_url_branch_or_directory_never_gets_to_git() {
    let Some(lab) = Lab::new().await else { return };
    let uri = format!("/api/v1/organizations/{}/git-destinations", lab.org);
    // The exporter of production: no `file://`.
    let production = lab.exporter_with(|options| options.allow_file_protocol = false);
    let app = router(
        AppState::with_totp_key(lab.pool().clone(), common::TOTP_KEY)
            .with_artifact_backend(lab.backend.clone())
            .with_git_exporter(production.clone()),
    );
    let good = json!({
        "name": "n", "url": "https://git.example.net/team/x.git", "branch": "main",
        "author_name": "Backup", "author_email": "backup@example.net", "credential_id": "c"
    });
    let hostile: Vec<(&str, Value, &str, &str)> = vec![
        (
            "url",
            json!("--upload-pack=touch /tmp/pwn"),
            "url",
            "invalid_url",
        ),
        (
            "url",
            json!("ext::sh,-c,touch%s,/tmp/pwn"),
            "url",
            "scheme_not_allowed",
        ),
        (
            "url",
            json!("ssh://git@-oProxyCommand=touch/x.git"),
            "url",
            "invalid_url",
        ),
        (
            "url",
            json!("https://user:pw@git.example.net/x.git"),
            "url",
            "credentials_in_url",
        ),
        (
            "url",
            json!("http://git.example.net/x.git"),
            "url",
            "scheme_not_allowed",
        ),
        ("url", json!("file:///etc"), "url", "scheme_not_allowed"),
        ("branch", json!("--upload-pack=evil"), "branch", "invalid"),
        ("branch", json!("-c"), "branch", "invalid"),
        ("branch", json!("a..b"), "branch", "invalid"),
        ("branch", json!("a b"), "branch", "invalid"),
        ("base_dir", json!("../outside"), "base_dir", "invalid"),
        ("base_dir", json!("/abs"), "base_dir", "invalid"),
        ("base_dir", json!(".git/hooks"), "base_dir", "invalid"),
        ("author_name", json!("a\nb"), "author_name", "invalid"),
        ("author_email", json!("a@b\nc"), "author_email", "invalid"),
    ];
    for (field, value, errored, code) in hostile {
        let mut body = good.clone();
        body[field] = value;
        let (status, _, answer) = call_on(
            &app,
            "POST",
            &uri,
            Some(&lab.admin.token),
            &[("Idempotency-Key", &key())],
            body,
        )
        .await;
        assert_eq!(status, StatusCode::BAD_REQUEST, "{field}: {answer}");
        assert_eq!(answer["errors"][errored], code, "{field}: {answer}");
    }
    // The database repeats the most dangerous rules for anything that bypasses the API.
    for (url, branch, base) in [
        ("file:///x y", "main", ""),
        ("https://u:p@h.example.net/x", "main", ""),
        ("ftp://h.example.net/x", "main", ""),
        ("https://h.example.net/x", "-c", ""),
        ("https://h.example.net/x", "a..b", ""),
        ("https://h.example.net/x", "main", "../x"),
        ("https://h.example.net/x", "main", ".git"),
    ] {
        let mut tx = lab.env.owner().await;
        let result = sqlx::query("INSERT INTO tarantula.git_destinations(organization_id,name,url,branch,base_dir,author_name,author_email) VALUES ($1,$2,$3,$4,$5,'a','a@b.c')")
            .bind(&lab.org)
            .bind(format!("hostile-{}", common::random_hex()))
            .bind(url)
            .bind(branch)
            .bind(base)
            .execute(&mut *tx)
            .await;
        assert!(
            matches!(&result, Err(sqlx::Error::Database(error)) if error.code().as_deref() == Some("23514")),
            "{url} {branch} {base}: {result:?}"
        );
    }
    // A `file://` row that got in anyway (the table accepts the scheme) is refused by the exporter
    // of production, which does not allow it.
    let remote = Remote::new();
    let destination = lab.destination(&remote).await;
    let asset = lab.asset().await;
    lab.version(&asset, "a", 0).await;
    let report = production
        .run_destination(&lab.org, &destination)
        .await
        .expect("run");
    assert_eq!(
        (report.status, report.error_code),
        (RunStatus::Failed, Some("url_not_allowed"))
    );
    assert_eq!(remote.tip("main"), None);
}

// -------------------------------------------------------------------------------------------------
// The credential
// -------------------------------------------------------------------------------------------------

#[tokio::test]
async fn the_credential_is_used_through_the_vault_and_shows_nowhere() {
    let Some(lab) = Lab::new().await else { return };
    let token = "tok-t17-marker-9f3a1c77d2";
    // A real profile sealed with the credential key, the way the API of 03-T9 stores it.
    let vault = CredentialVault::new(&common::CREDENTIAL_KEY).unwrap();
    let mut tx = lab.env.owner().await;
    let credential: String = sqlx::query_scalar(
        "INSERT INTO tarantula.credential_profiles(organization_id,name,kind) VALUES ($1,$2,'https_token') RETURNING id",
    )
    .bind(&lab.org)
    .bind(format!("git-token-{}", common::random_hex()))
    .fetch_one(&mut *tx)
    .await
    .unwrap();
    let sealed = vault
        .seal(
            &lab.org,
            &credential,
            1,
            format!(r#"{{"token":"{token}"}}"#).as_bytes(),
        )
        .unwrap();
    sqlx::query("INSERT INTO tarantula.credential_secrets(organization_id,credential_id,nonce,ciphertext) VALUES ($1,$2,$3,$4)")
        .bind(&lab.org)
        .bind(&credential)
        .bind(sealed.nonce.to_vec())
        .bind(sealed.ciphertext)
        .execute(&mut *tx)
        .await
        .unwrap();
    tx.commit().await.unwrap();

    // Through the API: a destination on a closed loopback port (nothing real is contacted).
    let uri = format!("/api/v1/organizations/{}/git-destinations", lab.org);
    let (status, _, created) = call_on(
        &lab.app,
        "POST",
        &uri,
        Some(&lab.admin.token),
        &[("Idempotency-Key", &key())],
        json!({
            "name": format!("tok-{}", common::random_hex()), "url": "https://127.0.0.1:1/team/configs.git", "branch": "main",
            "author_name": "Backup", "author_email": "backup@example.net", "credential_id": credential
        }),
    )
    .await;
    assert_eq!(status, StatusCode::CREATED, "{created}");
    assert_eq!(created["enabled"], false, "a new destination is off");
    let id = created["id"].as_str().unwrap().to_owned();
    let (status, _, tested) = call_on(
        &lab.app,
        "POST",
        &format!("{uri}/{id}/test"),
        Some(&lab.admin.token),
        &[],
        Value::Null,
    )
    .await;
    assert_eq!(status, StatusCode::OK, "{tested}");
    assert_eq!(tested["ok"], false);
    assert_eq!(tested["error_code"], "remote_unreachable");
    // A run of the same destination, turned on, with a pending version: the failure is recorded.
    let asset = lab.asset().await;
    let (_, _, current) = call_on(
        &lab.app,
        "GET",
        &format!("{uri}/{id}"),
        Some(&lab.admin.token),
        &[],
        Value::Null,
    )
    .await;
    let (patched, _, _) = call_on(
        &lab.app,
        "PATCH",
        &format!("{uri}/{id}"),
        Some(&lab.admin.token),
        &[
            ("Idempotency-Key", &key()),
            ("If-Match", &format!("\"{}\"", current["revision"])),
        ],
        json!({"enabled": true}),
    )
    .await;
    assert_eq!(patched, StatusCode::OK);
    lab.version(&asset, "a", 0).await;
    let report = lab.run(&id).await;
    assert_eq!(
        (report.status, report.error_code),
        (RunStatus::Failed, Some("remote_unreachable"))
    );

    // The token is in the vault and nowhere else: answers, audit, queue, status.
    let mut shown = String::new();
    for path in [
        uri.clone(),
        format!("{uri}/{id}"),
        format!("{uri}/{id}/exports"),
    ] {
        let (_, _, body) = call_on(
            &lab.app,
            "GET",
            &path,
            Some(&lab.admin.token),
            &[],
            Value::Null,
        )
        .await;
        shown.push_str(&body.to_string());
    }
    shown.push_str(&format!("{:?}", lab.env.audit(&lab.org).await));
    shown.push_str(&format!("{:?}", lab.status(&id).await));
    shown.push_str(&format!("{:?}", lab.items(&id).await));
    shown.push_str(&tested.to_string());
    assert!(!shown.contains(token), "the token showed up");
    assert!(!shown.contains("Authorization") && !shown.contains("Bearer"));
    let mut tx = lab.env.owner().await;
    let tables: Vec<String> = sqlx::query_scalar(
        "SELECT t.table_name::text FROM information_schema.tables t WHERE t.table_schema='tarantula' AND t.table_type='BASE TABLE' AND t.table_name NOT IN ('credential_secrets')",
    )
    .fetch_all(&mut *tx)
    .await
    .unwrap();
    for table in tables {
        let rows: Option<String> = sqlx::query_scalar(sqlx::AssertSqlSafe(format!(
            "SELECT string_agg(t::text, E'\\n') FROM tarantula.{table} t"
        )))
        .fetch_one(&mut *tx)
        .await
        .unwrap_or(None);
        assert!(
            !rows.unwrap_or_default().contains(token),
            "the token is in {table}"
        );
    }
    tx.commit().await.unwrap();

    // The profile cannot be deleted while a destination uses it, and the API refuses a profile of the
    // wrong type for the transport.
    let (code, _, _) = call_on(
        &lab.app,
        "DELETE",
        &format!("/api/v1/organizations/{}/credentials/{credential}", lab.org),
        Some(&lab.admin.token),
        &[("Idempotency-Key", &key()), ("If-Match", "\"1\"")],
        Value::Null,
    )
    .await;
    assert_eq!(code, StatusCode::CONFLICT);
    let ssh_profile = lab.env.credential(&lab.org).await; // an SNMP profile: not usable for Git
    let (code, _, wrong) = call_on(
        &lab.app,
        "POST",
        &uri,
        Some(&lab.admin.token),
        &[("Idempotency-Key", &key())],
        json!({
            "name": "w", "url": "https://git.example.net/x.git", "branch": "main",
            "author_name": "Backup", "author_email": "backup@example.net", "credential_id": ssh_profile
        }),
    )
    .await;
    assert_eq!(code, StatusCode::BAD_REQUEST);
    assert_eq!(wrong["errors"]["credential_id"], "type_not_supported");
}

// -------------------------------------------------------------------------------------------------
// The API
// -------------------------------------------------------------------------------------------------

#[tokio::test]
async fn the_destinations_are_the_administrators_alone() {
    let Some(lab) = Lab::new().await else { return };
    let uri = format!("/api/v1/organizations/{}/git-destinations", lab.org);
    let remote = Remote::new();
    let destination = lab.destination(&remote).await;
    // No session: 401 before anything.
    let (code, _, _) = call_on(&lab.app, "GET", &uri, None, &[], Value::Null).await;
    assert_eq!(code, StatusCode::UNAUTHORIZED);
    // Operator and reader see nothing and change nothing; an administrator of another organization
    // does not even see that the organization exists.
    for person in [&lab.operator, &lab.reader] {
        for (method, path, body) in [
            ("GET", uri.clone(), Value::Null),
            ("GET", format!("{uri}/{destination}"), Value::Null),
            ("GET", format!("{uri}/{destination}/exports"), Value::Null),
            ("POST", format!("{uri}/{destination}/run"), Value::Null),
            ("POST", format!("{uri}/{destination}/test"), Value::Null),
            (
                "POST",
                format!("{uri}/{destination}/acknowledge-divergence"),
                Value::Null,
            ),
        ] {
            let (code, _, _) =
                call_on(&lab.app, method, &path, Some(&person.token), &[], body).await;
            assert_eq!(code, StatusCode::FORBIDDEN, "{method} {path}");
        }
    }
    let (code, _, _) = call_on(
        &lab.app,
        "GET",
        &uri,
        Some(&lab.other_admin.token),
        &[],
        Value::Null,
    )
    .await;
    assert_eq!(code, StatusCode::NOT_FOUND);
    let (code, _, _) = call_on(
        &lab.app,
        "GET",
        &format!("{uri}/{destination}"),
        Some(&lab.other_admin.token),
        &[],
        Value::Null,
    )
    .await;
    assert_eq!(code, StatusCode::NOT_FOUND);
    // The administrator of ANOTHER organization cannot reach this destination through its own.
    let other_uri = format!(
        "/api/v1/organizations/{}/git-destinations/{destination}",
        lab.other_org
    );
    let (code, _, _) = call_on(
        &lab.app,
        "GET",
        &other_uri,
        Some(&lab.other_admin.token),
        &[],
        Value::Null,
    )
    .await;
    assert_eq!(code, StatusCode::NOT_FOUND);
    let (code, _, listed) = call_on(
        &lab.app,
        "GET",
        &uri,
        Some(&lab.admin.token),
        &[],
        Value::Null,
    )
    .await;
    assert_eq!(code, StatusCode::OK);
    assert_eq!(listed["data"].as_array().unwrap().len(), 1);
}

#[tokio::test]
async fn a_destination_is_created_off_changed_with_if_match_and_deleted_with_its_holds() {
    let Some(lab) = Lab::new().await else { return };
    let remote = Remote::new();
    let uri = format!("/api/v1/organizations/{}/git-destinations", lab.org);
    let allowed = lab.exporter_with(|_| {});
    let app = router(
        AppState::with_totp_key(lab.pool().clone(), common::TOTP_KEY)
            .with_artifact_backend(lab.backend.clone())
            .with_git_exporter(allowed),
    );
    let name = format!("api-{}", common::random_hex());
    let body = json!({
        "name": name, "url": remote.url(), "branch": "main", "base_dir": "net",
        "author_name": "Backup", "author_email": "backup@example.net"
    });
    let create_key = key();
    let (code, headers, created) = call_on(
        &app,
        "POST",
        &uri,
        Some(&lab.admin.token),
        &[("Idempotency-Key", &create_key)],
        body.clone(),
    )
    .await;
    assert_eq!(code, StatusCode::CREATED, "{created}");
    assert_eq!(headers.get("ETag").unwrap(), "\"1\"");
    assert_eq!(created["enabled"], false);
    assert_eq!(created["status"]["state"], "idle");
    let id = created["id"].as_str().unwrap().to_owned();
    // Replay of the same key and body: the same answer, one destination.
    let (replayed, _, same) = call_on(
        &app,
        "POST",
        &uri,
        Some(&lab.admin.token),
        &[("Idempotency-Key", &create_key)],
        body.clone(),
    )
    .await;
    assert_eq!(replayed, StatusCode::CREATED);
    assert_eq!(same["id"], id);
    // Another key with the same name: conflict.
    let (dup, _, _) = call_on(
        &app,
        "POST",
        &uri,
        Some(&lab.admin.token),
        &[("Idempotency-Key", &key())],
        body.clone(),
    )
    .await;
    assert_eq!(dup, StatusCode::CONFLICT);
    // Same key, other body: conflict.
    let mut other = body.clone();
    other["branch"] = json!("other");
    let (clash, _, _) = call_on(
        &app,
        "POST",
        &uri,
        Some(&lab.admin.token),
        &[("Idempotency-Key", &create_key)],
        other,
    )
    .await;
    assert_eq!(clash, StatusCode::CONFLICT);

    // Turning it on needs the revision.
    let item = format!("{uri}/{id}");
    let (missing, _, _) = call_on(
        &app,
        "PATCH",
        &item,
        Some(&lab.admin.token),
        &[("Idempotency-Key", &key())],
        json!({"enabled": true}),
    )
    .await;
    assert_eq!(missing, StatusCode::PRECONDITION_REQUIRED);
    let (stale, _, _) = call_on(
        &app,
        "PATCH",
        &item,
        Some(&lab.admin.token),
        &[("Idempotency-Key", &key()), ("If-Match", "\"7\"")],
        json!({"enabled": true}),
    )
    .await;
    assert_eq!(stale, StatusCode::PRECONDITION_FAILED);
    let (patched, headers, on) = call_on(
        &app,
        "PATCH",
        &item,
        Some(&lab.admin.token),
        &[("Idempotency-Key", &key()), ("If-Match", "\"1\"")],
        json!({"enabled": true}),
    )
    .await;
    assert_eq!(patched, StatusCode::OK, "{on}");
    assert_eq!(headers.get("ETag").unwrap(), "\"2\"");
    assert_eq!(on["enabled"], true);
    // A body with an unknown field, and a field the API does not let a client choose, are refused.
    for extra in [
        json!({"revision": 9}),
        json!({"export_since": 0}),
        json!({"organization_id": "x"}),
        json!({"last_exported_sha": "a"}),
    ] {
        let (code, _, _) = call_on(
            &app,
            "PATCH",
            &item,
            Some(&lab.admin.token),
            &[("Idempotency-Key", &key()), ("If-Match", "\"2\"")],
            extra,
        )
        .await;
        assert_eq!(code, StatusCode::BAD_REQUEST);
    }

    // Run it by hand through the API.
    let asset = lab.asset().await;
    lab.version(&asset, "a", 0).await;
    let (ran, _, report) = call_on(
        &app,
        "POST",
        &format!("{item}/run"),
        Some(&lab.admin.token),
        &[],
        Value::Null,
    )
    .await;
    assert_eq!(ran, StatusCode::OK, "{report}");
    assert_eq!(report["result"], "done");
    assert_eq!(
        remote.files("main"),
        vec![format!("net/{}/no-site/{asset}/configuration.txt", lab.org)]
    );
    let (_, _, shown) = call_on(&app, "GET", &item, Some(&lab.admin.token), &[], Value::Null).await;
    assert_eq!(shown["status"]["state"], "ok");
    assert_eq!(shown["status"]["exported"], 1);
    assert_eq!(
        shown["status"]["last_exported_commit"],
        remote.tip("main").unwrap()
    );
    let (_, _, history) = call_on(
        &app,
        "GET",
        &format!("{item}/exports"),
        Some(&lab.admin.token),
        &[],
        Value::Null,
    )
    .await;
    assert_eq!(history["data"][0]["state"], "exported");
    assert!(history["data"][0]["commit"].is_string());
    assert!(history["next_cursor"].is_null());

    // A pending version is held; deleting the destination releases it, and nothing is deleted at the
    // remote.
    lab.version(&asset, "b", 1).await;
    let hidden = remote.bare.with_extension("away");
    std::fs::rename(&remote.bare, &hidden).unwrap();
    let (_, _, failed) = call_on(
        &app,
        "POST",
        &format!("{item}/run"),
        Some(&lab.admin.token),
        &[],
        Value::Null,
    )
    .await;
    assert_eq!(failed["result"], "failed");
    assert_eq!(lab.holds(&id).await, 1);
    let clone = lab.work.path().join(&lab.org).join(&id);
    assert!(
        clone.join("repo").is_dir(),
        "the working clone exists before the deletion"
    );
    let (stale_delete, _, _) = call_on(
        &app,
        "DELETE",
        &item,
        Some(&lab.admin.token),
        &[("If-Match", "\"1\"")],
        Value::Null,
    )
    .await;
    assert_eq!(stale_delete, StatusCode::PRECONDITION_FAILED);
    let (deleted, _, _) = call_on(
        &app,
        "DELETE",
        &item,
        Some(&lab.admin.token),
        &[("If-Match", "\"2\"")],
        Value::Null,
    )
    .await;
    assert_eq!(deleted, StatusCode::NO_CONTENT);
    assert!(
        !clone.exists(),
        "the working clone of a deleted destination is erased"
    );
    assert_eq!(lab.holds(&id).await, 0);
    assert!(lab.items(&id).await.is_empty());
    let (gone, _, _) = call_on(&app, "GET", &item, Some(&lab.admin.token), &[], Value::Null).await;
    assert_eq!(gone, StatusCode::NOT_FOUND);
    let actions = lab.audit_actions(&lab.org).await;
    for expected in [
        "git_destination.created",
        "git_destination.updated",
        "git_destination.run_requested",
        "git_destination.deleted",
    ] {
        assert!(actions.contains(&expected.to_owned()), "{expected}");
    }
}

#[tokio::test]
async fn turning_a_destination_off_releases_what_it_holds_and_the_limit_is_four() {
    let Some(lab) = Lab::new().await else { return };
    let remote = Remote::new();
    let destination = lab.destination(&remote).await;
    let asset = lab.asset().await;
    lab.version(&asset, "a", 0).await;
    let hidden = remote.bare.with_extension("away");
    std::fs::rename(&remote.bare, &hidden).unwrap();
    assert_eq!(lab.run(&destination).await.status, RunStatus::Failed);
    assert_eq!(lab.holds(&destination).await, 1);
    // Off: a paused destination does not stop the retention for ever.
    let mut tx = lab.env.owner().await;
    sqlx::query(
        "UPDATE tarantula.git_destinations SET enabled=false,revision=revision+1 WHERE id=$1",
    )
    .bind(&destination)
    .execute(&mut *tx)
    .await
    .unwrap();
    tx.commit().await.unwrap();
    assert_eq!(lab.holds(&destination).await, 0);
    // On again, and it holds the pending item again when it runs.
    std::fs::rename(&hidden, &remote.bare).unwrap();
    let mut tx = lab.env.owner().await;
    sqlx::query(
        "UPDATE tarantula.git_destinations SET enabled=true,revision=revision+1 WHERE id=$1",
    )
    .bind(&destination)
    .execute(&mut *tx)
    .await
    .unwrap();
    tx.commit().await.unwrap();
    assert_eq!(lab.run(&destination).await.status, RunStatus::Done);
    assert_eq!(remote.count("main"), 1);

    // At most four destinations per organization.
    let org = lab.env.org("git-limit").await;
    for index in 0..4 {
        lab.destination_in(
            &org,
            &format!("file:///tmp/limit-{index}.git"),
            "main",
            "",
            false,
        )
        .await;
    }
    let mut tx = lab.env.owner().await;
    let fifth = sqlx::query("INSERT INTO tarantula.git_destinations(organization_id,name,url,branch,author_name,author_email) VALUES ($1,'fifth','file:///tmp/five.git','main','a','a@b.c')")
        .bind(&org)
        .execute(&mut *tx)
        .await;
    assert!(
        matches!(&fifth, Err(sqlx::Error::Database(error)) if error.code().as_deref() == Some("54000")),
        "{fifth:?}"
    );
}

// -------------------------------------------------------------------------------------------------
// The database
// -------------------------------------------------------------------------------------------------

#[tokio::test]
async fn every_routine_refuses_an_organization_that_is_not_the_context() {
    let Some(lab) = Lab::new().await else { return };
    let remote = Remote::new();
    let destination = lab.destination(&remote).await;
    let org = lab.org.clone();
    let version = vec![0_u8; 16];
    // The context is ANOTHER organization's: each routine says PTA20 and touches nothing.
    let calls: Vec<(
        &str,
        sqlx::query::Query<'_, sqlx::Postgres, sqlx::postgres::PgArguments>,
    )> = vec![
        (
            "enqueue",
            sqlx::query("SELECT tarantula.git_export_enqueue($1,$2,10)")
                .bind(&org)
                .bind(&destination),
        ),
        (
            "claim",
            sqlx::query("SELECT * FROM tarantula.git_export_claim($1,$2,10)")
                .bind(&org)
                .bind(&destination),
        ),
        (
            "mark",
            sqlx::query("SELECT tarantula.git_export_mark($1,$2,$3,'unchanged',NULL,NULL)")
                .bind(&org)
                .bind(&destination)
                .bind(&version),
        ),
        (
            "succeeded",
            sqlx::query("SELECT tarantula.git_export_succeeded($1,$2,NULL,0,0)")
                .bind(&org)
                .bind(&destination),
        ),
        (
            "failed",
            sqlx::query("SELECT tarantula.git_export_failed($1,$2,'remote_error',30,false)")
                .bind(&org)
                .bind(&destination),
        ),
        (
            "acknowledge",
            sqlx::query("SELECT tarantula.git_export_acknowledge($1,$2)")
                .bind(&org)
                .bind(&destination),
        ),
        (
            "credential",
            sqlx::query("SELECT * FROM tarantula.git_export_credential($1,$2)")
                .bind(&org)
                .bind(&destination),
        ),
        (
            "prune",
            sqlx::query("SELECT tarantula.git_export_prune($1,$2,10)")
                .bind(&org)
                .bind(&destination),
        ),
        (
            "state",
            sqlx::query("SELECT * FROM tarantula.git_export_state($1,$2)")
                .bind(&org)
                .bind(&destination),
        ),
    ];
    for (name, call) in calls {
        let mut tx = lab
            .env
            .runtime_tx(&lab.other_admin, false, &lab.other_org)
            .await;
        let result = call.execute(&mut *tx).await;
        assert!(
            matches!(&result, Err(sqlx::Error::Database(error)) if error.code().as_deref() == Some("PTA20")),
            "{name}: {result:?}"
        );
    }
    // And with NO organization in the context at all.
    let mut tx = lab.pool().begin().await.unwrap();
    let nothing = sqlx::query("SELECT * FROM tarantula.git_export_state($1,$2)")
        .bind(&org)
        .bind(&destination)
        .execute(&mut *tx)
        .await;
    assert!(
        matches!(&nothing, Err(sqlx::Error::Database(error)) if error.code().as_deref() == Some("PTA20")),
        "{nothing:?}"
    );
}

#[tokio::test]
async fn the_application_role_reads_what_administrators_read_and_writes_only_the_configuration() {
    let Some(lab) = Lab::new().await else { return };
    let remote = Remote::new();
    let destination = lab.destination(&remote).await;
    let asset = lab.asset().await;
    lab.version(&asset, "a", 0).await;
    assert_eq!(lab.run(&destination).await.status, RunStatus::Done);
    let count = |sql: &'static str| sql;
    // Reading: the administrator of the organization sees all three tables; an operator, a reader and
    // the administrator of another organization see nothing.
    for (person, org, expected) in [
        (&lab.admin, lab.org.clone(), 1_i64),
        (&lab.operator, lab.org.clone(), 0),
        (&lab.reader, lab.org.clone(), 0),
        (&lab.other_admin, lab.other_org.clone(), 0),
    ] {
        for table in [
            "git_destinations",
            "git_destination_status",
            "git_export_items",
        ] {
            let mut tx = lab.env.runtime_tx(person, false, &org).await;
            let seen: i64 = sqlx::query_scalar(sqlx::AssertSqlSafe(format!(
                "SELECT count(*) FROM tarantula.{table} WHERE organization_id='{}'",
                lab.org
            )))
            .fetch_one(&mut *tx)
            .await
            .unwrap();
            assert_eq!(seen, expected, "{table} seen by {}", person.username);
        }
    }
    // Writing: never the status or the queue, whatever the role; the configuration only in its
    // columns, and only as an administrator.
    let forbidden = [
        count("UPDATE tarantula.git_destination_status SET state='ok',attempts=0"),
        count("UPDATE tarantula.git_destination_status SET last_exported_sha=NULL"),
        count("DELETE FROM tarantula.git_destination_status"),
        count(
            "INSERT INTO tarantula.git_destination_status(destination_id,organization_id) VALUES ('x','y')",
        ),
        count(
            "UPDATE tarantula.git_export_items SET state='exported',commit_sha='0000000000000000000000000000000000000000'",
        ),
        count("DELETE FROM tarantula.git_export_items"),
        count(
            "INSERT INTO tarantula.git_export_items(destination_id,organization_id,version_id) VALUES ('x','y','\\x00000000000000000000000000000000')",
        ),
        // (with the revision advancing, so that only the column privilege can be what refuses them)
        count(
            "UPDATE tarantula.git_destinations SET organization_id=organization_id,revision=revision+1",
        ),
        count(
            "UPDATE tarantula.git_destinations SET export_since=export_since-interval '1 year',revision=revision+1",
        ),
        count("UPDATE tarantula.git_destinations SET id=id,revision=revision+1"),
        count("UPDATE tarantula.git_destinations SET created_by=created_by,revision=revision+1"),
        count("UPDATE tarantula.git_destinations SET created_at=created_at,revision=revision+1"),
    ];
    for sql in forbidden {
        let mut tx = lab.env.runtime_tx(&lab.admin, false, &lab.org).await;
        let result = sqlx::query(sql).execute(&mut *tx).await;
        assert!(
            matches!(&result, Err(sqlx::Error::Database(error)) if error.code().as_deref() == Some("42501")),
            "{sql}: {result:?}"
        );
    }
    // An operator cannot change a destination (RLS: no row to update), an administrator can.
    let mut tx = lab.env.runtime_tx(&lab.operator, false, &lab.org).await;
    let none =
        sqlx::query("UPDATE tarantula.git_destinations SET name='renamed',revision=revision+1")
            .execute(&mut *tx)
            .await
            .unwrap();
    assert_eq!(none.rows_affected(), 0);
    let mut tx = lab.env.runtime_tx(&lab.admin, false, &lab.org).await;
    let some = sqlx::query(
        "UPDATE tarantula.git_destinations SET name=name||'-2',revision=revision+1 WHERE id=$1",
    )
    .bind(&destination)
    .execute(&mut *tx)
    .await
    .unwrap();
    assert_eq!(some.rows_affected(), 1);
    // The revision only advances by one, even for an administrator.
    let jump = sqlx::query("UPDATE tarantula.git_destinations SET revision=revision+5 WHERE id=$1")
        .bind(&destination)
        .execute(&mut *tx)
        .await;
    assert!(
        matches!(&jump, Err(sqlx::Error::Database(error)) if error.code().as_deref() == Some("42501")),
        "{jump:?}"
    );
    // A finished item never changes, not even for the owner of the schema.
    let mut tx = lab.env.owner().await;
    let changed =
        sqlx::query("UPDATE tarantula.git_export_items SET attempts=99 WHERE destination_id=$1")
            .bind(&destination)
            .execute(&mut *tx)
            .await;
    assert!(
        matches!(&changed, Err(sqlx::Error::Database(error)) if error.code().as_deref() == Some("42501")),
        "{changed:?}"
    );
}

// -------------------------------------------------------------------------------------------------
// What the repository and the remote could do to the SERVER
// -------------------------------------------------------------------------------------------------

#[tokio::test]
async fn the_hooks_of_the_working_clone_never_run() {
    let Some(lab) = Lab::new().await else { return };
    let remote = Remote::new();
    let destination = lab.destination(&remote).await;
    let asset = lab.asset().await;
    lab.version(&asset, "a", 0).await;
    assert_eq!(lab.run(&destination).await.status, RunStatus::Done);
    // Hooks planted in the working clone (it lives in a directory the SERVER writes to) for every
    // moment `git` offers one that `--no-verify` does not cover.
    let hooks = lab
        .work
        .path()
        .join(&lab.org)
        .join(&destination)
        .join("repo/.git/hooks");
    std::fs::create_dir_all(&hooks).unwrap();
    let marker = lab.work.path().join("hook-ran");
    for name in [
        "post-checkout",
        "post-commit",
        "post-merge",
        "reference-transaction",
        "pre-push",
        "pre-commit",
        "commit-msg",
    ] {
        let path = hooks.join(name);
        std::fs::write(
            &path,
            format!(
                "#!/bin/sh\necho ran >> '{}'\nexit 0\n",
                marker.to_string_lossy().replace('\\', "/")
            ),
        )
        .unwrap();
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            std::fs::set_permissions(&path, std::fs::Permissions::from_mode(0o755)).unwrap();
        }
    }
    lab.version(&asset, "b", 1).await;
    let report = lab.run(&destination).await;
    assert_eq!(report.status, RunStatus::Done, "{report:?}");
    assert_eq!(remote.count("main"), 2);
    assert!(!marker.exists(), "a hook of the working clone ran");
}

#[tokio::test]
async fn a_link_in_the_remote_cannot_make_the_export_write_outside_the_clone() {
    let Some(lab) = Lab::new().await else { return };
    let remote = Remote::new();
    let destination = lab.destination(&remote).await;
    let outside = tempfile::tempdir().unwrap();
    // The remote already holds a SYMBOLIC LINK named like the first directory of our path, pointing
    // at a directory outside (built with plumbing, so it works on any file system).
    let scratch = tempfile::tempdir().unwrap();
    git_ok(scratch.path(), &["init", "--quiet", "-b", "main"]);
    let target = outside.path().to_string_lossy().replace('\\', "/");
    std::fs::write(scratch.path().join("link-target"), target.as_bytes()).unwrap();
    let blob = git_ok(scratch.path(), &["hash-object", "-w", "link-target"]);
    git_ok(
        scratch.path(),
        &[
            "update-index",
            "--add",
            "--cacheinfo",
            &format!("120000,{blob},{}", lab.org),
        ],
    );
    let tree = git_ok(scratch.path(), &["write-tree"]);
    let commit = git_ok(scratch.path(), &["commit-tree", &tree, "-m", "a link"]);
    git_ok(
        scratch.path(),
        &[
            "push",
            "--quiet",
            &remote.url(),
            &format!("{commit}:refs/heads/main"),
        ],
    );
    let asset = lab.asset().await;
    lab.version(&asset, "a", 0).await;
    let report = lab.run(&destination).await;
    // Nothing went through the link: the run fails as a local error (a file where a directory should
    // be) or refuses to follow it. It never writes outside.
    assert_eq!(report.status, RunStatus::Failed, "{report:?}");
    assert_eq!(
        std::fs::read_dir(outside.path()).unwrap().count(),
        0,
        "something was written through the link"
    );
    assert_eq!(remote.count("main"), 1, "nothing was pushed");
}

#[tokio::test]
async fn an_artifact_that_cannot_be_read_is_retried_and_not_refused() {
    let Some(lab) = Lab::new().await else { return };
    let remote = Remote::new();
    let destination = lab.destination(&remote).await;
    let asset = lab.asset().await;
    let version = lab.version(&asset, "a", 0).await;
    // The file of the sanitized artifact disappears from the storage (a disk problem).
    let artifact: Vec<u8> = {
        let mut tx = lab.env.owner().await;
        let id = sqlx::query_scalar::<_, Vec<u8>>(
            "SELECT sanitized_artifact_id FROM tarantula.config_versions WHERE id=$1",
        )
        .bind(&version)
        .fetch_one(&mut *tx)
        .await
        .unwrap();
        tx.commit().await.unwrap();
        id
    };
    let id: [u8; 16] = artifact.as_slice().try_into().unwrap();
    lab.backend.remove(&lab.org, &id).unwrap();
    let report = lab.run(&destination).await;
    assert_eq!(
        (report.status, report.error_code),
        (RunStatus::Failed, Some("artifact_unavailable"))
    );
    assert_eq!(
        lab.items(&destination).await[0].0,
        "pending",
        "a storage problem is not a refusal"
    );
    assert_eq!(lab.holds(&destination).await, 1);
}

#[tokio::test]
async fn one_run_per_destination_at_a_time() {
    let Some(lab) = Lab::new().await else { return };
    let remote = Remote::new();
    let destination = lab.destination(&remote).await;
    let asset = lab.asset().await;
    lab.version(&asset, "a", 0).await;
    // Another process holds the lock of the destination.
    let mut guard = lab.pool().begin().await.unwrap();
    let held: bool = sqlx::query_scalar("SELECT pg_try_advisory_xact_lock(hashtextextended($1,0))")
        .bind(format!("git_export_run|{destination}"))
        .fetch_one(&mut *guard)
        .await
        .unwrap();
    assert!(held);
    assert_eq!(lab.run(&destination).await.status, RunStatus::Busy);
    let uri = format!(
        "/api/v1/organizations/{}/git-destinations/{destination}/run",
        lab.org
    );
    let (code, _, body) = call_on(
        &lab.app,
        "POST",
        &uri,
        Some(&lab.admin.token),
        &[],
        Value::Null,
    )
    .await;
    assert_eq!(code, StatusCode::CONFLICT, "{body}");
    assert_eq!(body["code"], "git_export_run_in_progress");
    assert_eq!(remote.tip("main"), None);
    guard.rollback().await.unwrap();
    assert_eq!(lab.run(&destination).await.status, RunStatus::Done);
}

#[tokio::test]
async fn the_connection_test_reports_the_branch_and_changes_nothing() {
    let Some(lab) = Lab::new().await else { return };
    let remote = Remote::new();
    let destination = lab.destination(&remote).await;
    let uri = format!(
        "/api/v1/organizations/{}/git-destinations/{destination}/test",
        lab.org
    );
    let (code, _, empty) = call_on(
        &lab.app,
        "POST",
        &uri,
        Some(&lab.admin.token),
        &[],
        Value::Null,
    )
    .await;
    assert_eq!(code, StatusCode::OK, "{empty}");
    assert_eq!(
        (empty["ok"].clone(), empty["branch_exists"].clone()),
        (json!(true), json!(false))
    );
    let asset = lab.asset().await;
    lab.version(&asset, "a", 0).await;
    assert_eq!(lab.run(&destination).await.status, RunStatus::Done);
    let (_, _, present) = call_on(
        &lab.app,
        "POST",
        &uri,
        Some(&lab.admin.token),
        &[],
        Value::Null,
    )
    .await;
    assert_eq!(present["branch_exists"], true);
    // A remote that is not there: a fixed code, not the text of git.
    std::fs::rename(&remote.bare, remote.bare.with_extension("away")).unwrap();
    let (_, _, down) = call_on(
        &lab.app,
        "POST",
        &uri,
        Some(&lab.admin.token),
        &[],
        Value::Null,
    )
    .await;
    assert_eq!(
        (down["ok"].clone(), down["error_code"].clone()),
        (json!(false), json!("remote_unreachable"))
    );
    assert!(!down.to_string().contains("fatal"), "{down}");
    let after = lab.status(&destination).await;
    assert_eq!(
        (after.state.as_str(), after.attempts),
        ("ok", 0),
        "a test never counts as a failure of the export"
    );
    assert!(
        lab.audit_actions(&lab.org)
            .await
            .contains(&"git_destination.tested".to_owned())
    );
}

#[tokio::test]
async fn the_history_pages_by_cursor_and_the_scheduler_stops_when_told() {
    let Some(lab) = Lab::new().await else { return };
    let remote = Remote::new();
    let destination = lab.destination(&remote).await;
    let asset = lab.asset().await;
    for (index, name) in ["a", "b", "c"].into_iter().enumerate() {
        lab.version(&asset, name, index as i64).await;
    }
    assert_eq!(lab.run(&destination).await.exported, 3);
    let uri = format!(
        "/api/v1/organizations/{}/git-destinations/{destination}/exports",
        lab.org
    );
    let (_, _, first) = call_on(
        &lab.app,
        "GET",
        &format!("{uri}?limit=2"),
        Some(&lab.admin.token),
        &[],
        Value::Null,
    )
    .await;
    assert_eq!(first["data"].as_array().unwrap().len(), 2);
    let cursor = first["next_cursor"]
        .as_str()
        .expect("a next page")
        .to_owned();
    let (_, _, second) = call_on(
        &lab.app,
        "GET",
        &format!("{uri}?limit=2&cursor={cursor}"),
        Some(&lab.admin.token),
        &[],
        Value::Null,
    )
    .await;
    assert_eq!(second["data"].as_array().unwrap().len(), 1);
    assert!(second["next_cursor"].is_null());
    let seen: Vec<i64> = first["data"]
        .as_array()
        .unwrap()
        .iter()
        .chain(second["data"].as_array().unwrap())
        .map(|row| row["sequence"].as_i64().unwrap())
        .collect();
    assert!(
        seen.windows(2).all(|pair| pair[0] > pair[1]),
        "newest first, no repeats: {seen:?}"
    );
    for bad in ["?limit=0", "?limit=101", "?cursor=abc", "?state=nope"] {
        let (code, _, _) = call_on(
            &lab.app,
            "GET",
            &format!("{uri}{bad}"),
            Some(&lab.admin.token),
            &[],
            Value::Null,
        )
        .await;
        assert_eq!(code, StatusCode::BAD_REQUEST, "{bad}");
    }
    // The scheduler returns as soon as it is told to stop.
    let (stop, listen) = tokio::sync::watch::channel(false);
    let task = tokio::spawn(tarantula_server::git_export::run_scheduler(
        lab.exporter.clone(),
        Duration::from_secs(3600),
        listen,
    ));
    stop.send(true).unwrap();
    tokio::time::timeout(Duration::from_secs(5), task)
        .await
        .expect("stopped in time")
        .unwrap();
}
