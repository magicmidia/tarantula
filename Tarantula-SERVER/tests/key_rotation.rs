//! B6: `tarantula-server keys rotate`. What is proved, against a database of its OWN (a rotation rewrites every account
//! and every secret of the database, so it cannot share the instance with the other suites; the name `tarantula_b6_test_*`
//! satisfies their guard) and, for the PKI, against real files:
//!
//! * `totp` and `credential`: what was sealed with the old key opens with the new one, the old one no longer opens it, the
//!   secret is the same, and an audit row says WHICH key and how many rows, never a value;
//! * a failure in the middle (a row that does not open, a write refused on the second row, a wrong current key) leaves
//!   every row under the OLD key, never a mix; `--dry-run` writes nothing;
//! * a runtime session in the database (the SERVER is not stopped) refuses the rotation, and the control proves that the
//!   same rotation runs once it is gone;
//! * `pki`: the sealed file moves to the new key atomically; a wrong current key leaves the original untouched.

mod common;

use std::env;

use sqlx::{PgPool, migrate::Migrator, postgres::PgPoolOptions};
use tarantula_server::{
    credential_profiles::CredentialVault,
    credentials::{decrypt_totp_secret, encrypt_totp_secret, verify_totp_key},
    key_rotation::{Key, RotationError, rotate_database},
    pki::{
        PkiAuthority,
        authority::{INTERMEDIATE_CSR_FILE, INTERMEDIATE_KEY_FILE, ROOT_CERT_FILE},
        cli,
    },
};

static MIGRATOR: Migrator = sqlx::migrate!("./migrations");
const OLD: [u8; 32] = [0x61; 32];
const NEW: [u8; 32] = [0x62; 32];
const SECRET: &[u8] = b"JBSWY3DPEHPK3PXPJBSWY3DPEHPK3PXP";
const SENTINEL: &[u8] = b"b6-sentinel-password-9d2f";

fn env_url(name: &str) -> Option<String> {
    env::var(name).ok().filter(|value| !value.is_empty())
}

fn with_database(url: &str, database: &str) -> String {
    let cut = url.rfind('/').expect("a database URL");
    format!("{}/{database}", &url[..cut])
}

struct Scene {
    admin: PgPool,
    owner: PgPool,
    runtime_url: String,
    recovery_url: Option<String>,
    name: String,
}

impl Scene {
    async fn open() -> Option<Self> {
        let (Some(super_url), Some(runtime_url), Some(owner_url)) = (
            env_url("TARANTULA_TEST_SUPERUSER_DATABASE_URL"),
            env_url("TARANTULA_TEST_DATABASE_URL"),
            env_url("TARANTULA_TEST_MIGRATION_DATABASE_URL"),
        ) else {
            common::skip(
                "the disposable PostgreSQL credentials (with the superuser) are not configured",
            );
            return None;
        };
        let admin = PgPool::connect(&super_url).await.expect("superuser pool");
        let name = format!("tarantula_b6_test_{}", common::random_hex());
        sqlx::query(sqlx::AssertSqlSafe(format!(
            "CREATE DATABASE \"{name}\" OWNER tarantula_owner TEMPLATE template0"
        )))
        .execute(&admin)
        .await
        .expect("create database");
        let owner = PgPoolOptions::new()
            .max_connections(1)
            .connect(&with_database(&owner_url, &name))
            .await
            .expect("owner pool");
        MIGRATOR.run(&owner).await.expect("migrate");
        Some(Self {
            admin,
            owner,
            runtime_url: with_database(&runtime_url, &name),
            recovery_url: env_url("TARANTULA_TEST_RECOVERY_DATABASE_URL")
                .map(|url| with_database(&url, &name)),
            name,
        })
    }

    /// A transaction of the owner in global context, as the fixtures of the other suites do.
    async fn tx(&self) -> sqlx::Transaction<'static, sqlx::Postgres> {
        let mut tx = self.owner.begin().await.expect("transaction");
        sqlx::query("SELECT set_config('tarantula.global_administrator','true',true)")
            .execute(&mut *tx)
            .await
            .expect("context");
        tx
    }

    async fn totp_users(&self, count: usize) {
        let mut tx = self.tx().await;
        for index in 0..count {
            sqlx::query(
                "INSERT INTO tarantula.users(username,display_name,password_hash,encrypted_totp_secret,status) VALUES ($1,'Fixture','x',$2,$3)",
            )
            .bind(format!("user{index}"))
            .bind(encrypt_totp_secret(&OLD, SECRET).expect("seal"))
            .bind(if index == 0 { "suspended" } else { "active" })
            .execute(&mut *tx)
            .await
            .expect("user");
        }
        tx.commit().await.expect("commit");
    }

    async fn totp_rows(&self) -> Vec<Vec<u8>> {
        let mut tx = self.tx().await;
        let rows =
            sqlx::query_scalar("SELECT encrypted_totp_secret FROM tarantula.users ORDER BY id")
                .fetch_all(&mut *tx)
                .await
                .expect("rows");
        tx.rollback().await.expect("rollback");
        rows
    }

    /// Two profiles of one organization, the second logically deleted, each with a secret sealed under `OLD`; the key check
    /// of the installation is registered as the first start would. Returns `(organization, [(id, revision)])`.
    async fn credentials(&self) -> (String, Vec<(String, i64)>) {
        let vault = CredentialVault::new(&OLD).expect("vault");
        let mut tx = self.tx().await;
        let organization: String = sqlx::query_scalar(
            "INSERT INTO tarantula.organizations(name) VALUES ('b6') RETURNING id",
        )
        .fetch_one(&mut *tx)
        .await
        .expect("organization");
        let mut made = Vec::new();
        for (name, revision) in [("a", 1_i64), ("b", 1)] {
            let id: String = sqlx::query_scalar(
                "INSERT INTO tarantula.credential_profiles(organization_id,name,kind) VALUES ($1,$2,'telnet_password') RETURNING id",
            )
            .bind(&organization)
            .bind(name)
            .fetch_one(&mut *tx)
            .await
            .expect("profile");
            let sealed = vault
                .seal(&organization, &id, revision, SENTINEL)
                .expect("seal");
            sqlx::query(
                "INSERT INTO tarantula.credential_secrets(organization_id,credential_id,nonce,ciphertext) VALUES ($1,$2,$3,$4)",
            )
            .bind(&organization)
            .bind(&id)
            .bind(sealed.nonce.as_slice())
            .bind(&sealed.ciphertext)
            .execute(&mut *tx)
            .await
            .expect("secret");
            made.push((id, revision));
        }
        sqlx::query("UPDATE tarantula.credential_profiles SET deleted_at = now() WHERE id = $1")
            .bind(&made[1].0)
            .execute(&mut *tx)
            .await
            .expect("delete");
        sqlx::query("INSERT INTO tarantula.credential_key_check(check_value) VALUES ($1)")
            .bind(vault.key_check_value())
            .execute(&mut *tx)
            .await
            .expect("key check");
        tx.commit().await.expect("commit");
        (organization, made)
    }

    async fn sealed(&self, id: &str) -> (Vec<u8>, Vec<u8>) {
        let mut tx = self.tx().await;
        let pair = sqlx::query_as(
            "SELECT nonce, ciphertext FROM tarantula.credential_secrets WHERE credential_id = $1",
        )
        .bind(id)
        .fetch_one(&mut *tx)
        .await
        .expect("sealed");
        tx.rollback().await.expect("rollback");
        pair
    }

    async fn key_check(&self) -> Vec<u8> {
        let mut tx = self.tx().await;
        let value = sqlx::query_scalar("SELECT check_value FROM tarantula.credential_key_check")
            .fetch_one(&mut *tx)
            .await
            .expect("key check");
        tx.rollback().await.expect("rollback");
        value
    }

    async fn audit(&self) -> Vec<String> {
        let mut tx = self.tx().await;
        let rows = sqlx::query_scalar(
            "SELECT details::text FROM tarantula.audit_events WHERE action = 'keys.rotated' ORDER BY occurred_at",
        )
        .fetch_all(&mut *tx)
        .await
        .expect("audit");
        tx.rollback().await.expect("rollback");
        rows
    }
}

impl Drop for Scene {
    fn drop(&mut self) {
        let (admin, name) = (self.admin.clone(), self.name.clone());
        let _ = std::thread::spawn(move || {
            let Ok(runtime) = tokio::runtime::Builder::new_current_thread()
                .enable_all()
                .build()
            else {
                return;
            };
            runtime.block_on(async move {
                let _ = sqlx::query(sqlx::AssertSqlSafe(format!(
                    "DROP DATABASE IF EXISTS \"{name}\" WITH (FORCE)"
                )))
                .execute(&admin)
                .await;
            });
        })
        .join();
    }
}

#[tokio::test]
async fn totp_secrets_move_to_the_new_key_and_the_old_one_no_longer_opens_them() {
    let Some(scene) = Scene::open().await else {
        return;
    };
    scene.totp_users(3).await;

    // Control: nothing is audited or changed by a dry run, which only counts.
    let before = scene.totp_rows().await;
    let (dry, _) = rotate_database(&scene.owner, Key::Totp, &OLD, &NEW, true)
        .await
        .expect("dry run");
    assert_eq!(dry.rows, 3);
    assert_eq!(scene.totp_rows().await, before);
    assert!(scene.audit().await.is_empty());

    let (report, audited) = rotate_database(&scene.owner, Key::Totp, &OLD, &NEW, false)
        .await
        .expect("rotation");
    assert_eq!((report.rows, audited), (3, true));
    let after = scene.totp_rows().await;
    assert_eq!(after.len(), 3);
    for sealed in &after {
        assert_eq!(
            &**decrypt_totp_secret(&NEW, sealed).expect("new key"),
            SECRET
        );
        assert!(
            decrypt_totp_secret(&OLD, sealed).is_err(),
            "the old key must not open it"
        );
    }
    // The audit says which key and how many; no value, no key.
    let audit = scene.audit().await;
    assert_eq!(audit.len(), 1);
    assert!(
        audit[0].contains("\"totp\"") && audit[0].contains('3'),
        "{audit:?}"
    );
    for leak in [
        hex(&OLD),
        hex(&NEW),
        String::from_utf8_lossy(SECRET).into_owned(),
    ] {
        assert!(!audit[0].contains(&leak), "the audit carries a secret");
    }
}

#[tokio::test]
async fn a_wrong_current_key_changes_nothing_for_totp() {
    let Some(scene) = Scene::open().await else {
        return;
    };
    scene.totp_users(2).await;
    let before = scene.totp_rows().await;
    let error = rotate_database(&scene.owner, Key::Totp, &[0x63; 32], &NEW, false)
        .await
        .expect_err("the current key is not the one of the data");
    assert_eq!(error, RotationError::RowNotOpenable);
    assert_eq!(scene.totp_rows().await, before);
    assert!(scene.audit().await.is_empty());
    // Control: the right key rotates the same database.
    rotate_database(&scene.owner, Key::Totp, &OLD, &NEW, false)
        .await
        .expect("rotation with the right key");
}

#[tokio::test]
async fn credential_secrets_move_with_their_context_and_the_key_check_follows() {
    let Some(scene) = Scene::open().await else {
        return;
    };
    let (organization, profiles) = scene.credentials().await;
    let (old_vault, new_vault) = (
        CredentialVault::new(&OLD).expect("vault"),
        CredentialVault::new(&NEW).expect("vault"),
    );

    let (report, audited) = rotate_database(&scene.owner, Key::Credential, &OLD, &NEW, false)
        .await
        .expect("rotation");
    // Both profiles, the logically deleted one included.
    assert_eq!((report.rows, audited), (2, true));
    for (id, revision) in &profiles {
        let (nonce, ciphertext) = scene.sealed(id).await;
        let opened = new_vault
            .open(&organization, id, *revision, &nonce, &ciphertext)
            .expect("opens under the new key, for its own context");
        assert_eq!(&**opened, SENTINEL);
        assert!(
            old_vault
                .open(&organization, id, *revision, &nonce, &ciphertext)
                .is_err()
        );
        // The context is still part of the seal: the same bytes do not open for another revision.
        assert!(
            new_vault
                .open(&organization, id, *revision + 1, &nonce, &ciphertext)
                .is_err()
        );
    }
    // The startup check of the SERVER now matches the new key only.
    let stored = scene.key_check().await;
    assert!(new_vault.key_check_matches(&stored));
    assert!(!old_vault.key_check_matches(&stored));
    assert!(scene.audit().await[0].contains("\"credential\""));
}

#[tokio::test]
async fn a_credential_rotation_that_fails_in_the_middle_leaves_every_secret_under_the_old_key() {
    let Some(scene) = Scene::open().await else {
        return;
    };
    let (organization, profiles) = scene.credentials().await;
    let old_vault = CredentialVault::new(&OLD).expect("vault");
    let before = (
        scene.sealed(&profiles[0].0).await,
        scene.sealed(&profiles[1].0).await,
    );

    // The database refuses the write of the SECOND row (rows go in id order): the first one was already rewritten in the
    // transaction, and must go back.
    let (first, second) = {
        let mut ids = [profiles[0].0.clone(), profiles[1].0.clone()];
        ids.sort();
        (ids[0].clone(), ids[1].clone())
    };
    sqlx::query(sqlx::AssertSqlSafe(format!(
        "CREATE FUNCTION tarantula.b6_refuse() RETURNS trigger LANGUAGE plpgsql AS $$ BEGIN \
         IF NEW.credential_id = '{second}' THEN RAISE EXCEPTION 'b6 refuses'; END IF; RETURN NEW; END $$"
    )))
    .execute(&scene.owner)
    .await
    .expect("function");
    sqlx::query(
        "CREATE TRIGGER b6_refuse BEFORE UPDATE ON tarantula.credential_secrets FOR EACH ROW EXECUTE FUNCTION tarantula.b6_refuse()",
    )
    .execute(&scene.owner)
    .await
    .expect("trigger");

    let error = rotate_database(&scene.owner, Key::Credential, &OLD, &NEW, false)
        .await
        .expect_err("the second write is refused");
    assert_eq!(error, RotationError::Database);
    for (id, revision) in &profiles {
        let (nonce, ciphertext) = scene.sealed(id).await;
        assert_eq!(
            &**old_vault
                .open(&organization, id, *revision, &nonce, &ciphertext)
                .expect("still under the old key"),
            SENTINEL
        );
    }
    assert_eq!(
        (scene.sealed(&first).await, scene.sealed(&second).await),
        if first == profiles[0].0 {
            before
        } else {
            (before.1, before.0)
        },
        "not a byte of any secret changed"
    );
    assert!(old_vault.key_check_matches(&scene.key_check().await));
    assert!(scene.audit().await.is_empty());

    // Control: without the refusal the same rotation runs.
    sqlx::query("DROP TRIGGER b6_refuse ON tarantula.credential_secrets")
        .execute(&scene.owner)
        .await
        .expect("drop trigger");
    rotate_database(&scene.owner, Key::Credential, &OLD, &NEW, false)
        .await
        .expect("rotation without the refusal");
}

#[tokio::test]
async fn a_current_key_that_is_not_the_one_the_installation_registered_is_refused() {
    let Some(scene) = Scene::open().await else {
        return;
    };
    let (_, profiles) = scene.credentials().await;
    let before = scene.sealed(&profiles[0].0).await;
    let error = rotate_database(&scene.owner, Key::Credential, &[0x63; 32], &NEW, false)
        .await
        .expect_err("not the registered key");
    assert_eq!(error, RotationError::WrongCurrentKey);
    assert_eq!(scene.sealed(&profiles[0].0).await, before);
}

#[tokio::test]
async fn a_runtime_session_in_the_database_refuses_the_rotation_until_the_server_is_stopped() {
    let Some(scene) = Scene::open().await else {
        return;
    };
    scene.totp_users(1).await;
    let before = scene.totp_rows().await;
    let runtime = PgPoolOptions::new()
        .max_connections(1)
        .after_connect(|connection, _| {
            Box::pin(async move {
                sqlx::query("SET ROLE tarantula_runtime")
                    .execute(connection)
                    .await
                    .map(|_| ())
            })
        })
        .connect(&scene.runtime_url)
        .await
        .expect("runtime pool");
    // A session of the SERVER (the pool keeps its connection).
    sqlx::query("SELECT 1")
        .execute(&runtime)
        .await
        .expect("runtime session");
    let error = rotate_database(&scene.owner, Key::Totp, &OLD, &NEW, false)
        .await
        .expect_err("the SERVER is not stopped");
    assert_eq!(error, RotationError::ServerRunning);
    assert_eq!(scene.totp_rows().await, before);

    runtime.close().await;
    // Control: the same rotation, once the session is gone.
    rotate_database(&scene.owner, Key::Totp, &OLD, &NEW, false)
        .await
        .expect("rotation with the SERVER stopped");
}

#[tokio::test]
async fn after_a_totp_rotation_the_old_key_is_refused_by_every_command_that_checks_it_and_the_new_one_is_accepted()
 {
    let Some(scene) = Scene::open().await else {
        return;
    };
    scene.totp_users(2).await;
    // The first command that touches TOTP registers the key (as `serve` does at its first start); a different key is refused.
    verify_totp_key(&scene.owner, &OLD)
        .await
        .expect("first start registers the key");
    verify_totp_key(&scene.owner, &OLD)
        .await
        .expect("same key again");
    assert!(
        verify_totp_key(&scene.owner, &NEW).await.is_err(),
        "before the rotation the new key is not the installation's"
    );
    // The registered value is what proves the current key: a wrong one is refused before any row is read.
    let before = scene.totp_rows().await;
    let error = rotate_database(&scene.owner, Key::Totp, &[0x63; 32], &NEW, false)
        .await
        .expect_err("not the registered key");
    assert_eq!(error, RotationError::WrongCurrentKey);
    assert_eq!(scene.totp_rows().await, before);

    rotate_database(&scene.owner, Key::Totp, &OLD, &NEW, false)
        .await
        .expect("rotation");
    // A restart (or a console) with the OLD key is refused; with the new one it runs.
    let refused = verify_totp_key(&scene.owner, &OLD)
        .await
        .expect_err("the old key is refused");
    assert!(refused.contains("does not match"), "{refused}");
    verify_totp_key(&scene.owner, &NEW)
        .await
        .expect("the new key is accepted");
}

#[tokio::test]
async fn the_first_registration_of_the_totp_key_needs_a_key_that_opens_an_existing_secret() {
    let Some(scene) = Scene::open().await else {
        return;
    };
    // Accounts sealed with OLD exist before any command registered a key (an installation older than the check).
    scene.totp_users(2).await;
    let registered = || async {
        let mut tx = scene.tx().await;
        let count: i64 = sqlx::query_scalar("SELECT count(*) FROM tarantula.totp_key_check")
            .fetch_one(&mut *tx)
            .await
            .expect("count");
        tx.rollback().await.expect("rollback");
        count
    };
    let refused = verify_totp_key(&scene.owner, &NEW)
        .await
        .expect_err("a key that opens no existing secret must not become the installation's");
    assert!(refused.contains("does not open"), "{refused}");
    assert_eq!(registered().await, 0, "nothing was registered");
    // Control: the key the accounts were created with registers, and then the other one is the mismatch.
    verify_totp_key(&scene.owner, &OLD)
        .await
        .expect("registers");
    assert_eq!(registered().await, 1);
    assert!(verify_totp_key(&scene.owner, &NEW).await.is_err());
}

#[tokio::test]
async fn an_installation_without_accounts_registers_the_first_key_it_sees() {
    let Some(scene) = Scene::open().await else {
        return;
    };
    verify_totp_key(&scene.owner, &NEW)
        .await
        .expect("no account to contradict the key");
    assert!(verify_totp_key(&scene.owner, &OLD).await.is_err());
}

#[tokio::test]
async fn an_open_recovery_console_session_refuses_the_rotation() {
    let Some(scene) = Scene::open().await else {
        return;
    };
    let Some(recovery_url) = scene.recovery_url.clone() else {
        common::skip("the recovery login of the disposable PostgreSQL is not configured");
        return;
    };
    scene.totp_users(1).await;
    let recovery = PgPoolOptions::new()
        .max_connections(1)
        .after_connect(|connection, _| {
            Box::pin(async move {
                sqlx::query("SET ROLE tarantula_recovery")
                    .execute(connection)
                    .await
                    .map(|_| ())
            })
        })
        .connect(&recovery_url)
        .await
        .expect("recovery pool");
    sqlx::query("SELECT 1")
        .execute(&recovery)
        .await
        .expect("console session");
    let before = scene.totp_rows().await;
    let error = rotate_database(&scene.owner, Key::Totp, &OLD, &NEW, false)
        .await
        .expect_err("a console is open");
    assert_eq!(error, RotationError::ServerRunning);
    assert_eq!(scene.totp_rows().await, before);
    recovery.close().await;
    // Control: the same rotation once the console is closed.
    rotate_database(&scene.owner, Key::Totp, &OLD, &NEW, false)
        .await
        .expect("rotation with the console closed");
}

fn hex(bytes: &[u8]) -> String {
    bytes.iter().map(|byte| format!("{byte:02x}")).collect()
}

/// A PKI directory of the SERVER with a sealed intermediate under `OLD` (root offline, CSR, signature, import).
fn pki_directory(now: i64) -> tempfile::TempDir {
    let root = tempfile::tempdir().expect("root dir");
    let server = tempfile::tempdir().expect("server dir");
    cli::init_root(root.path(), "b6 root password 1", now).expect("root");
    cli::init_intermediate(server.path(), &OLD).expect("intermediate");
    let signed = server.path().join("signed.pem");
    cli::sign_intermediate(
        root.path(),
        "b6 root password 1",
        &server.path().join(INTERMEDIATE_CSR_FILE),
        &signed,
        1095,
        now,
    )
    .expect("sign");
    cli::import_intermediate(
        server.path(),
        &OLD,
        &signed,
        &root.path().join(ROOT_CERT_FILE),
        now,
    )
    .expect("import");
    server
}

#[test]
fn the_pki_intermediate_moves_to_the_new_key_atomically() {
    let now = cli::unix_now();
    let dir = pki_directory(now);
    let file = dir.path().join(INTERMEDIATE_KEY_FILE);
    let original = std::fs::read(&file).expect("sealed file");

    // A wrong current key: the original file is untouched and no leftover is kept.
    assert!(cli::rotate_intermediate_key(dir.path(), &[0x63; 32], &NEW).is_err());
    assert_eq!(std::fs::read(&file).expect("sealed file"), original);
    assert!(
        !dir.path()
            .join(format!("{INTERMEDIATE_KEY_FILE}.new"))
            .exists()
    );
    PkiAuthority::load(dir.path(), &OLD, 86_400).expect("still under the old key");

    // A dry run proves the file opens, writes nothing.
    cli::check_intermediate_key(dir.path(), &OLD).expect("opens with the current key");
    assert!(cli::check_intermediate_key(dir.path(), &NEW).is_err());
    assert_eq!(std::fs::read(&file).expect("sealed file"), original);

    cli::rotate_intermediate_key(dir.path(), &OLD, &NEW).expect("rotation");
    assert_ne!(std::fs::read(&file).expect("sealed file"), original);
    assert!(
        !dir.path()
            .join(format!("{INTERMEDIATE_KEY_FILE}.new"))
            .exists()
    );
    PkiAuthority::load(dir.path(), &NEW, 86_400).expect("opens under the new key");
    assert!(PkiAuthority::load(dir.path(), &OLD, 86_400).is_err());
}
