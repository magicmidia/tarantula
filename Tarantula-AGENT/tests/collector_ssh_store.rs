//! Chaves de host no SQLite da organizacao (03-T5): selo contra adulteracao, isolamento por
//! organizacao e ativo, estados, relatorios e falha fechada. Sem laboratorio nem rede.

mod ssh_support;

use std::sync::Arc;

use sqlx::sqlite::{SqliteConnectOptions, SqlitePoolOptions};
use ssh_support::{ASSET, NOW};
use tarantula_agent::{
    collector::host_keys::{
        Fingerprint, HostKeyError, HostKeyPolicy, HostKeyReject, KeyState, SeenKey, check, install,
        known_keys, mark_reported, pending_reports,
    },
    spool::{OrganizationId, OrganizationStore},
};
use zeroize::Zeroizing;

fn fp(seed: char) -> Fingerprint {
    Fingerprint::parse(&format!("SHA256:{}", seed.to_string().repeat(43))).expect("fp")
}

fn seen(seed: char) -> SeenKey {
    SeenKey {
        algorithm: "ssh-ed25519".to_owned(),
        fingerprint: fp(seed),
    }
}

async fn store(root: &std::path::Path, org: &str) -> Arc<OrganizationStore> {
    Arc::new(
        OrganizationStore::open(
            root,
            OrganizationId::new(org).expect("org"),
            Zeroizing::new([9; 32]),
        )
        .await
        .expect("store"),
    )
}

/// Conexao SEPARADA ao arquivo (o que um atacante local com acesso ao disco teria).
async fn raw(store: &OrganizationStore) -> sqlx::SqlitePool {
    SqlitePoolOptions::new()
        .max_connections(1)
        .connect_with(SqliteConnectOptions::new().filename(store.directory().join("state.sqlite")))
        .await
        .expect("conexao crua")
}

async fn verdict(store: &OrganizationStore, asset: &str, seed: char) -> Result<(), HostKeyReject> {
    check(store, asset, seen(seed), HostKeyPolicy::Deny, NOW).await
}

#[tokio::test]
async fn only_an_installed_approved_key_is_trusted_and_only_for_its_asset() {
    let dir = tempfile::tempdir().unwrap();
    let store = store(dir.path(), "org-a").await;
    assert_eq!(
        verdict(&store, ASSET, 'a').await,
        Err(HostKeyReject::Unapproved)
    );
    install(
        &store,
        ASSET,
        "ssh-ed25519",
        &fp('a'),
        KeyState::Approved,
        NOW,
    )
    .await
    .unwrap();
    assert_eq!(verdict(&store, ASSET, 'a').await, Ok(()));
    // Outro ativo da mesma organizacao nao herda a aprovacao.
    assert_eq!(
        verdict(&store, "asset-2", 'a').await,
        Err(HostKeyReject::Unapproved)
    );
    // Outra chave no ativo aprovado e mudanca.
    assert!(matches!(
        verdict(&store, ASSET, 'b').await,
        Err(HostKeyReject::Changed { .. })
    ));
}

#[tokio::test]
async fn a_row_edited_outside_the_agent_never_gains_trust() {
    let dir = tempfile::tempdir().unwrap();
    let store = store(dir.path(), "org-a").await;
    // Uma candidata promovida a aprovada direto no arquivo: o selo nao confere.
    assert!(verdict(&store, ASSET, 'a').await.is_err());
    let raw = raw(&store).await;
    sqlx::query("UPDATE host_keys SET state = 'approved'")
        .execute(&raw)
        .await
        .unwrap();
    assert_eq!(
        verdict(&store, ASSET, 'a').await,
        Err(HostKeyReject::Unapproved)
    );
    assert!(known_keys(&store, ASSET).await.unwrap().is_empty());

    // Uma aprovada inserida com selo falso tambem e ignorada.
    sqlx::query("DELETE FROM host_keys")
        .execute(&raw)
        .await
        .unwrap();
    sqlx::query("INSERT INTO host_keys (asset_id, algorithm, fingerprint, state, first_seen_unix, last_seen_unix, seen_count, sealed) VALUES (?, 'ssh-ed25519', ?, 'approved', 1, 1, 0, zeroblob(64))")
        .bind(ASSET)
        .bind(fp('c').as_str())
        .execute(&raw)
        .await
        .unwrap();
    assert_eq!(
        verdict(&store, ASSET, 'c').await,
        Err(HostKeyReject::Unapproved)
    );
    sqlx::query("DELETE FROM host_keys")
        .execute(&raw)
        .await
        .unwrap();

    // Revogada que volta a "aprovada" no arquivo continua revogada para o AGENT (o selo e do estado
    // revogado, o estado editado nao abre).
    install(
        &store,
        ASSET,
        "ssh-ed25519",
        &fp('d'),
        KeyState::Revoked,
        NOW,
    )
    .await
    .unwrap();
    sqlx::query("UPDATE host_keys SET state = 'approved' WHERE fingerprint = ?")
        .bind(fp('d').as_str())
        .execute(&raw)
        .await
        .unwrap();
    assert_eq!(
        verdict(&store, ASSET, 'd').await,
        Err(HostKeyReject::Unapproved)
    );
}

#[tokio::test]
async fn a_row_copied_from_another_organization_is_not_trusted() {
    let dir = tempfile::tempdir().unwrap();
    let org_a = store(dir.path(), "org-a").await;
    let org_b = store(dir.path(), "org-b").await;
    install(
        &org_a,
        ASSET,
        "ssh-ed25519",
        &fp('a'),
        KeyState::Approved,
        NOW,
    )
    .await
    .unwrap();
    let (algorithm, sealed): (String, Vec<u8>) =
        sqlx::query_as("SELECT algorithm, sealed FROM host_keys WHERE fingerprint = ?")
            .bind(fp('a').as_str())
            .fetch_one(&raw(&org_a).await)
            .await
            .unwrap();
    sqlx::query("INSERT INTO host_keys (asset_id, algorithm, fingerprint, state, first_seen_unix, last_seen_unix, seen_count, sealed) VALUES (?, ?, ?, 'approved', 1, 1, 0, ?)")
        .bind(ASSET)
        .bind(algorithm)
        .bind(fp('a').as_str())
        .bind(sealed)
        .execute(&raw(&org_b).await)
        .await
        .unwrap();
    assert_eq!(verdict(&org_a, ASSET, 'a').await, Ok(()));
    assert_eq!(
        verdict(&org_b, ASSET, 'a').await,
        Err(HostKeyReject::Unapproved)
    );
}

#[tokio::test]
async fn approving_a_new_key_revokes_the_old_one_and_revocation_is_final() {
    let dir = tempfile::tempdir().unwrap();
    let store = store(dir.path(), "org-a").await;
    for seed in ['a', 'b'] {
        install(
            &store,
            ASSET,
            "ssh-ed25519",
            &fp(seed),
            KeyState::Approved,
            NOW,
        )
        .await
        .unwrap();
    }
    assert_eq!(verdict(&store, ASSET, 'b').await, Ok(()));
    assert_eq!(
        verdict(&store, ASSET, 'a').await,
        Err(HostKeyReject::Revoked)
    );
    let approved = known_keys(&store, ASSET)
        .await
        .unwrap()
        .into_iter()
        .filter(|key| key.state == KeyState::Approved)
        .count();
    assert_eq!(approved, 1);
    // Revogada nao volta.
    assert_eq!(
        install(
            &store,
            ASSET,
            "ssh-ed25519",
            &fp('a'),
            KeyState::Approved,
            NOW
        )
        .await,
        Err(HostKeyError::RevokedIsFinal)
    );
    assert_eq!(
        verdict(&store, ASSET, 'a').await,
        Err(HostKeyReject::Revoked)
    );
    // O banco tambem garante um unico aprovado por ativo e algoritmo.
    let duplicate = sqlx::query("INSERT INTO host_keys (asset_id, algorithm, fingerprint, state, first_seen_unix, last_seen_unix, seen_count, sealed) VALUES (?, 'ssh-ed25519', ?, 'approved', 1, 1, 0, zeroblob(64))")
        .bind(ASSET)
        .bind(fp('e').as_str())
        .execute(&raw(&store).await)
        .await;
    assert!(duplicate.is_err());
}

#[tokio::test]
async fn candidates_and_alerts_are_reported_once_and_bounded() {
    let dir = tempfile::tempdir().unwrap();
    let store = store(dir.path(), "org-a").await;
    install(
        &store,
        ASSET,
        "ssh-ed25519",
        &fp('a'),
        KeyState::Approved,
        NOW,
    )
    .await
    .unwrap();
    // Dez chaves diferentes tentadas: todas recusadas, no maximo 8 candidatas guardadas.
    for seed in "bcdefghijk".chars() {
        assert!(verdict(&store, ASSET, seed).await.is_err());
        // Repetir a mesma chave nao gera outro alerta enquanto o primeiro nao foi entregue.
        assert!(verdict(&store, ASSET, seed).await.is_err());
    }
    let (candidates, alerts) = pending_reports(&store, 100).await.unwrap();
    assert_eq!(candidates.len(), 8);
    assert_eq!(alerts.len(), 10);
    assert!(alerts.iter().all(|alert| alert.kind == "changed"));
    assert!(candidates.iter().all(|candidate| candidate.seen_count == 2));

    let ids: Vec<i64> = alerts.iter().map(|alert| alert.id).collect();
    mark_reported(&store, &candidates, &ids).await.unwrap();
    let (candidates, alerts) = pending_reports(&store, 100).await.unwrap();
    assert!(candidates.is_empty() && alerts.is_empty());
    // Uma chave que nao coube nas candidatas ('j') volta a alertar depois de o anterior ser entregue.
    assert!(verdict(&store, ASSET, 'j').await.is_err());
    assert_eq!(pending_reports(&store, 100).await.unwrap().1.len(), 1);
    // Candidata ja registrada: continua pendente, sem alerta novo.
    assert_eq!(
        verdict(&store, ASSET, 'b').await,
        Err(HostKeyReject::PendingApproval)
    );
    assert_eq!(pending_reports(&store, 100).await.unwrap().1.len(), 1);
}

#[tokio::test]
async fn a_broken_store_refuses_the_connection() {
    let dir = tempfile::tempdir().unwrap();
    let store = store(dir.path(), "org-a").await;
    install(
        &store,
        ASSET,
        "ssh-ed25519",
        &fp('a'),
        KeyState::Approved,
        NOW,
    )
    .await
    .unwrap();
    assert_eq!(verdict(&store, ASSET, 'a').await, Ok(()));
    sqlx::query("DROP TABLE host_keys")
        .execute(&raw(&store).await)
        .await
        .unwrap();
    // Mesmo a chave que era aprovada: sem como decidir, recusa.
    assert_eq!(
        verdict(&store, ASSET, 'a').await,
        Err(HostKeyReject::Unavailable)
    );
}
