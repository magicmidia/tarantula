//! 03-T11, lado do AGENT: armazenamento local de artefatos cifrado por organizacao. O que isto
//! prova: o arquivo no disco nao tem o conteudo em claro e nao abre sem a chave, sob outro nome ou
//! truncado/adulterado; a guarda de disco recusa artefato NOVO mas nunca apaga pendencia; so um recibo
//! que descreve este artefato o libera para a purga; uma queda no meio da escrita nao deixa nada
//! anunciado; e um disco fisicamente cheio nao deixa rastro.

use std::{
    path::{Path, PathBuf},
    sync::Arc,
    time::Duration,
};

use sqlx::sqlite::{SqliteConnectOptions, SqlitePoolOptions};
use tarantula_agent::{
    artifact_store::{
        ArtifactError, ArtifactState, ArtifactStore, LOCAL_BLOCK_BYTES, Receipt, Representation,
        StoredArtifact,
    },
    log::Logger,
    spool::{OrganizationId, OrganizationStore},
    storage_guard::{
        MIB, ManualSpaceMeter, OsSpaceMeter, StorageGuard, StoragePolicy, StorageState,
    },
};
use zeroize::Zeroizing;

const NOW: i64 = 1_800_000_000;

fn content(len: usize, seed: u8) -> Vec<u8> {
    (0..len)
        .map(|n| (n as u8).wrapping_mul(7).wrapping_add(seed))
        .collect()
}

async fn open(root: &Path, organization: &str, key: u8) -> OrganizationStore {
    OrganizationStore::open(
        root,
        OrganizationId::new(organization).unwrap(),
        Zeroizing::new([key; 32]),
    )
    .await
    .unwrap()
}

fn artifact_path(store: &OrganizationStore, artifact: &StoredArtifact) -> PathBuf {
    let name: String = artifact
        .local_id
        .iter()
        .map(|b| format!("{b:02x}"))
        .collect();
    store
        .directory()
        .join("artifacts")
        .join(format!("{name}.tab"))
}

fn read_all(
    store: &ArtifactStore<'_>,
    artifact: &StoredArtifact,
) -> Result<Vec<u8>, ArtifactError> {
    let mut reader = store.open(artifact)?;
    let mut bytes = Vec::new();
    while let Some(block) = reader.next_block()? {
        bytes.extend_from_slice(&block);
    }
    Ok(bytes)
}

fn receipt() -> Receipt {
    Receipt {
        central_artifact_id: [3; 16],
        central_commit_id: [4; 16],
        committed_at_unix: NOW + 5,
    }
}

#[tokio::test]
async fn a_stored_artifact_is_encrypted_authenticated_and_reads_back() {
    let root = tempfile::tempdir().unwrap();
    let org = open(root.path(), "org-a", 1).await;
    let store = ArtifactStore::new(&org);
    let data = content(2 * LOCAL_BLOCK_BYTES as usize + 777, 1);
    let artifact = store
        .put(Some("asset-1"), Representation::Raw, &data, NOW)
        .await
        .unwrap();
    assert_eq!(artifact.state, ArtifactState::Pending);
    assert_eq!(read_all(&store, &artifact).unwrap(), data);
    assert_eq!(store.pending().await.unwrap(), vec![artifact.clone()]);

    let stored = std::fs::read(artifact_path(&org, &artifact)).unwrap();
    assert!(
        !stored.windows(64).any(|w| w == &data[1000..1064]),
        "no plaintext on disk"
    );
    // O hash do conteudo inteiro e o tamanho guardados sao os verdadeiros.
    assert_eq!(
        artifact.sha256.as_slice(),
        ring::digest::digest(&ring::digest::SHA256, &data).as_ref()
    );
    assert_eq!(artifact.size, data.len() as u64);
}

#[tokio::test]
async fn the_file_does_not_open_when_copied_renamed_truncated_or_tampered() {
    let root = tempfile::tempdir().unwrap();
    let org = open(root.path(), "org-a", 1).await;
    let store = ArtifactStore::new(&org);
    let data = content(LOCAL_BLOCK_BYTES as usize + 99, 2);
    let artifact = store
        .put(None, Representation::Sanitized, &data, NOW)
        .await
        .unwrap();
    let path = artifact_path(&org, &artifact);
    let original = std::fs::read(&path).unwrap();

    // Adulterado: um bit no meio, e o fim cortado.
    let mut flipped = original.clone();
    flipped[original.len() / 2] ^= 1;
    std::fs::write(&path, &flipped).unwrap();
    assert!(matches!(
        read_all(&store, &artifact),
        Err(ArtifactError::Integrity)
    ));
    std::fs::write(&path, &original[..original.len() - 10]).unwrap();
    assert!(matches!(
        store.open(&artifact),
        Err(ArtifactError::Integrity)
    ));
    std::fs::write(&path, &original).unwrap();
    assert_eq!(read_all(&store, &artifact).unwrap(), data);

    // A copia do arquivo cifrado em outra organizacao/chave, mesmo com o mesmo nome, nao abre.
    let other = open(root.path(), "org-b", 9).await;
    let other_store = ArtifactStore::new(&other);
    std::fs::create_dir_all(other.directory().join("artifacts")).unwrap();
    std::fs::copy(&path, artifact_path(&other, &artifact)).unwrap();
    let mut stolen = artifact.clone();
    stolen.organization_id = "org-b".to_owned();
    assert!(matches!(
        read_all(&other_store, &stolen),
        Err(ArtifactError::Integrity)
    ));
    // O mesmo arquivo sob o nome de outro artefato da mesma organizacao tambem nao.
    let second = store
        .put(
            None,
            Representation::Sanitized,
            &content(LOCAL_BLOCK_BYTES as usize + 99, 3),
            NOW,
        )
        .await
        .unwrap();
    std::fs::copy(&path, artifact_path(&org, &second)).unwrap();
    assert!(matches!(
        read_all(&store, &second),
        Err(ArtifactError::Integrity)
    ));
}

#[tokio::test]
async fn invalid_and_oversized_artifacts_are_refused_without_a_trace() {
    let root = tempfile::tempdir().unwrap();
    let org = open(root.path(), "org-a", 1).await;
    let store = ArtifactStore::new(&org).with_max_bytes(1000);
    assert!(matches!(
        store.put(None, Representation::Raw, b"", NOW).await,
        Err(ArtifactError::Invalid)
    ));
    assert!(matches!(
        store.put(Some(""), Representation::Raw, b"x", NOW).await,
        Err(ArtifactError::Invalid)
    ));
    assert!(matches!(
        store
            .put(Some("a\nb"), Representation::Raw, b"x", NOW)
            .await,
        Err(ArtifactError::Invalid)
    ));
    assert!(matches!(
        store.put(None, Representation::Raw, &[1; 1001], NOW).await,
        Err(ArtifactError::TooLarge)
    ));
    assert!(
        store
            .put(None, Representation::Raw, &[1; 1000], NOW)
            .await
            .is_ok()
    );
    assert_eq!(store.pending().await.unwrap().len(), 1);
}

fn guard(dir: &Path, meter: &ManualSpaceMeter) -> Arc<StorageGuard> {
    Arc::new(StorageGuard::new(
        StoragePolicy {
            min_free_bytes: 4 * MIB,
            critical_reserve_bytes: MIB,
            ..StoragePolicy::default()
        },
        Arc::new(meter.clone()),
        dir,
        &dir.join("storage-reserve.bin"),
        Logger::memory().0,
    ))
}

#[tokio::test]
async fn a_paused_volume_refuses_new_artifacts_but_never_drops_a_pending_one() {
    let root = tempfile::tempdir().unwrap();
    let meter = ManualSpaceMeter::new(100 * MIB, 90 * MIB);
    let storage = guard(root.path(), &meter);
    let org = open(root.path(), "org-a", 1)
        .await
        .with_storage_guard(storage.clone());
    let store = ArtifactStore::new(&org);
    let kept = store
        .put(None, Representation::Raw, &content(5000, 4), NOW)
        .await
        .unwrap();

    meter.set_available(MIB); // abaixo do piso: pausa
    assert_eq!(storage.evaluate().state, StorageState::Paused);
    assert!(matches!(
        store
            .put(None, Representation::Raw, &content(5000, 5), NOW)
            .await,
        Err(ArtifactError::StoragePaused)
    ));
    // A purga, mesmo "muito depois", nao toca numa pendencia sem recibo.
    assert_eq!(
        store
            .purge_confirmed(NOW + 365 * 24 * 3600, Duration::ZERO)
            .await
            .unwrap(),
        0
    );
    assert_eq!(read_all(&store, &kept).unwrap(), content(5000, 4));

    meter.set_available(90 * MIB);
    assert_eq!(storage.evaluate().state, StorageState::Normal);
    assert!(
        store
            .put(None, Representation::Raw, &content(5000, 5), NOW)
            .await
            .is_ok()
    );
}

#[tokio::test]
async fn only_a_receipt_that_describes_this_artifact_releases_it_and_the_purge_waits_for_retention()
{
    let root = tempfile::tempdir().unwrap();
    let org = open(root.path(), "org-a", 1).await;
    let store = ArtifactStore::new(&org);
    let artifact = store
        .put(None, Representation::Normalized, &content(3000, 6), NOW)
        .await
        .unwrap();

    let wrong_hash = [0_u8; 32];
    for (sha, size) in [
        (wrong_hash, artifact.size),
        (artifact.sha256, artifact.size + 1),
    ] {
        assert!(matches!(
            store
                .confirm(&artifact.local_id, &sha, size, receipt(), NOW + 10)
                .await,
            Err(ArtifactError::ReceiptMismatch)
        ));
    }
    assert!(matches!(
        store
            .confirm(
                &artifact.local_id,
                &artifact.sha256,
                artifact.size,
                Receipt {
                    committed_at_unix: 0,
                    ..receipt()
                },
                NOW + 10
            )
            .await,
        Err(ArtifactError::ReceiptMismatch)
    ));
    assert_eq!(
        store.get(&artifact.local_id).await.unwrap().unwrap().state,
        ArtifactState::Pending
    );

    store
        .confirm(
            &artifact.local_id,
            &artifact.sha256,
            artifact.size,
            receipt(),
            NOW + 10,
        )
        .await
        .unwrap();
    // Idempotente para o mesmo recibo; outro recibo para o mesmo artefato e conflito.
    store
        .confirm(
            &artifact.local_id,
            &artifact.sha256,
            artifact.size,
            receipt(),
            NOW + 99,
        )
        .await
        .unwrap();
    assert!(matches!(
        store
            .confirm(
                &artifact.local_id,
                &artifact.sha256,
                artifact.size,
                Receipt {
                    central_commit_id: [9; 16],
                    ..receipt()
                },
                NOW + 99
            )
            .await,
        Err(ArtifactError::ReceiptMismatch)
    ));
    assert!(store.pending().await.unwrap().is_empty());

    let retention = Duration::from_secs(7 * 24 * 3600);
    assert_eq!(
        store
            .purge_confirmed(NOW + 10 + 3600, retention)
            .await
            .unwrap(),
        0,
        "retention not over"
    );
    assert!(artifact_path(&org, &artifact).exists());
    assert_eq!(
        store
            .purge_confirmed(NOW + 10 + retention.as_secs() as i64, retention)
            .await
            .unwrap(),
        1
    );
    assert!(!artifact_path(&org, &artifact).exists());
    assert!(store.get(&artifact.local_id).await.unwrap().is_none());
}

#[tokio::test]
async fn a_crash_in_the_middle_of_a_write_leaves_nothing_announced() {
    let root = tempfile::tempdir().unwrap();
    let org = open(root.path(), "org-a", 1).await;
    let store = ArtifactStore::new(&org);
    let good = store
        .put(None, Representation::Raw, &content(2000, 7), NOW)
        .await
        .unwrap();
    let directory = org.directory().to_path_buf();
    drop(org);

    // Reproduz uma queda depois do INSERT `writing` e do temporario, antes do renome.
    let pool = SqlitePoolOptions::new()
        .max_connections(1)
        .connect_with(SqliteConnectOptions::new().filename(directory.join("state.sqlite")))
        .await
        .unwrap();
    let ghost = "0123456789abcdef0123456789abcdef";
    sqlx::query("INSERT INTO artifacts (artifact_id, organization_id, representation, sha256, size_bytes, block_size, created_at_unix, state) VALUES (?1,'org-a','raw',?2,10,262144,?3,'writing')")
        .bind(ghost)
        .bind([0_u8; 32].as_slice())
        .bind(NOW)
        .execute(&pool)
        .await
        .unwrap();
    pool.close().await;
    std::fs::write(
        directory.join("artifacts").join(format!("{ghost}.part")),
        b"half",
    )
    .unwrap();

    let org = open(root.path(), "org-a", 1).await;
    let store = ArtifactStore::new(&org);
    assert_eq!(
        store.pending().await.unwrap(),
        vec![good.clone()],
        "a writing row is never offered for upload"
    );
    assert_eq!(store.recover().await.unwrap(), 1);
    assert!(
        !directory
            .join("artifacts")
            .join(format!("{ghost}.part"))
            .exists()
    );
    assert_eq!(
        read_all(&store, &good).unwrap(),
        content(2000, 7),
        "the finished artifact is untouched"
    );
}

/// ENOSPC fisico: so roda em volume pequeno (`TARANTULA_TEST_SMALL_VOLUME`, tmpfs do Podman).
#[tokio::test]
async fn a_physically_full_disk_is_a_clean_refusal() {
    let Some(volume) = std::env::var_os("TARANTULA_TEST_SMALL_VOLUME") else {
        eprintln!("skipped: TARANTULA_TEST_SMALL_VOLUME is not set");
        return;
    };
    let work = tempfile::tempdir_in(volume).unwrap();
    let org = open(&work.path().join("orgs"), "org-full", 1).await;
    let _unused = OsSpaceMeter;
    let store = ArtifactStore::new(&org).with_max_bytes(64 * 1024 * 1024);
    let kept = store
        .put(None, Representation::Raw, &content(10_000, 8), NOW)
        .await
        .unwrap();
    let outcome = store
        .put(
            None,
            Representation::Raw,
            &vec![7_u8; 40 * 1024 * 1024],
            NOW,
        )
        .await;
    assert!(
        matches!(outcome, Err(ArtifactError::StorageFull)),
        "{outcome:?}"
    );
    assert_eq!(
        store.pending().await.unwrap(),
        vec![kept.clone()],
        "no row for the failed one"
    );
    let leftovers: Vec<_> = std::fs::read_dir(org.directory().join("artifacts"))
        .unwrap()
        .collect();
    assert_eq!(leftovers.len(), 1, "no temporary file left behind");
    assert_eq!(read_all(&store, &kept).unwrap(), content(10_000, 8));
}
