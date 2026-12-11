//! B7: o engine ID SNMPv3 fixado por ativo no SQLite da organizacao: primeiro uso aprendido e relatado, o do pacote vence, o
//! recusado so e apagado depois da confirmacao do SERVER, isolamento por organizacao. Sem rede.

use tarantula_agent::{
    snmp_engines::{learn, mark_reported, pinned, record_changed, report_batch},
    spool::{OrganizationId, OrganizationStore},
};
use zeroize::Zeroizing;

const A: [u8; 8] = [0x80, 0, 0x1f, 0x88, 0x80, 1, 2, 3];
const B: [u8; 8] = [0x80, 0, 0x1f, 0x88, 0x80, 9, 9, 9];

async fn store(root: &std::path::Path, org: &str) -> OrganizationStore {
    OrganizationStore::open(
        root,
        OrganizationId::new(org).expect("org"),
        Zeroizing::new([9; 32]),
    )
    .await
    .expect("store")
}

#[tokio::test]
async fn the_first_authenticated_engine_is_learned_reported_and_never_replaced_by_a_later_one() {
    let dir = tempfile::tempdir().unwrap();
    let store = store(dir.path(), "org-a").await;
    assert_eq!(pinned(&store, None, "asset-1").await.unwrap(), None);
    assert!(learn(&store, None, "asset-1", &A).await.unwrap());
    assert_eq!(
        pinned(&store, None, "asset-1").await.unwrap(),
        Some(A.to_vec())
    );
    // um segundo engine NAO troca o fixado (fica a cargo de `record_changed`).
    assert!(!learn(&store, None, "asset-1", &B).await.unwrap());
    assert_eq!(
        pinned(&store, None, "asset-1").await.unwrap(),
        Some(A.to_vec())
    );
    // o relato: sobe ate o SERVER confirmar; depois de confirmado continua fixando o ativo.
    let sent = report_batch(&store, 64).await.unwrap();
    assert_eq!(sent, vec![("asset-1".to_owned(), A.to_vec(), true)]);
    mark_reported(&store, &sent).await.unwrap();
    assert!(report_batch(&store, 64).await.unwrap().is_empty());
    assert_eq!(
        pinned(&store, None, "asset-1").await.unwrap(),
        Some(A.to_vec())
    );
}

#[tokio::test]
async fn the_package_pin_wins_and_a_malformed_engine_is_never_stored_or_trusted() {
    let dir = tempfile::tempdir().unwrap();
    let store = store(dir.path(), "org-a").await;
    assert_eq!(
        pinned(&store, Some(&B), "asset-1").await.unwrap(),
        Some(B.to_vec())
    );
    assert!(
        !learn(&store, Some(&B), "asset-1", &A).await.unwrap(),
        "ja ha engine do SERVER: nada a aprender"
    );
    assert!(
        !learn(&store, None, "asset-1", &[1; 4]).await.unwrap(),
        "curto demais"
    );
    assert!(
        !learn(&store, None, "asset-1", &[1; 33]).await.unwrap(),
        "longo demais"
    );
    assert!(!record_changed(&store, "asset-1", &[]).await.unwrap());
    assert_eq!(
        pinned(&store, Some(&[1; 4]), "asset-1").await.unwrap(),
        None,
        "pino do pacote fora da forma nao fixa"
    );
    assert!(report_batch(&store, 64).await.unwrap().is_empty());
}

#[tokio::test]
async fn a_refused_engine_is_kept_until_the_server_confirms_and_the_list_per_asset_is_bounded() {
    let dir = tempfile::tempdir().unwrap();
    let store = store(dir.path(), "org-a").await;
    for index in 0..12u8 {
        let engine = [0x80, 0, 0, 0, 0, index];
        let kept = record_changed(&store, "asset-1", &engine).await.unwrap();
        assert_eq!(kept, index < 8, "no maximo 8 por ativo: {index}");
    }
    let sent = report_batch(&store, 64).await.unwrap();
    assert_eq!(sent.len(), 8);
    // outro ativo nao e afetado pelo teto
    assert!(record_changed(&store, "asset-2", &B).await.unwrap());
    // sem confirmacao nada some; com ela o recusado e apagado (e nao fixa nada)
    assert_eq!(report_batch(&store, 64).await.unwrap().len(), 9);
    mark_reported(&store, &sent).await.unwrap();
    assert_eq!(report_batch(&store, 64).await.unwrap().len(), 1);
    assert_eq!(pinned(&store, None, "asset-1").await.unwrap(), None);
}

#[tokio::test]
async fn the_engine_of_an_asset_is_isolated_by_organization() {
    let dir = tempfile::tempdir().unwrap();
    let a = store(dir.path(), "org-a").await;
    let b = store(dir.path(), "org-b").await;
    assert!(learn(&a, None, "asset-1", &A).await.unwrap());
    assert_eq!(pinned(&b, None, "asset-1").await.unwrap(), None);
    assert!(report_batch(&b, 64).await.unwrap().is_empty());
}
