//! B7: o engine ID SNMPv3 fixado por ativo (03-T9, requisito aberto). A descoberta do USM (RFC 3414 §4) nao e autenticada e a
//! mesma credencial pode servir a varios ativos: sem fixar, um equipamento trocado ou impostor com outro engine ID recebe o
//! trafego v3 sem aviso. Aqui ficam as decisoes locais do AGENT:
//!
//! * `pinned`: o engine que vale para o ativo. O do pacote assinado (SERVER) vence; sem ele, o aprendido localmente.
//! * `learn`: primeiro contato BEM autenticado (`SnmpClient::confirmed_engine_id`) e ainda sem engine fixado: guarda e relata.
//! * `record_changed`: engine recusado (`SnmpError::EngineIdChanged`, `SnmpClient::refused_engine_id`): guarda e relata.
//! * `report_batch` / `mark_reported`: o relato pela sessao (`HostKeyReport.snmp_engines`), so apagado depois do `stored` do SERVER.
//!
//! O SERVER decide pelo registro dele e nunca troca o fixado sozinho; o AGENT recusa (falha fechada) o que diverge.
//! O chamador e `neighbors::collect` (a coleta de vizinhos v3 do `jobs.rs`); o relato leva `authenticated = true` so para o
//! aprendido (resposta com MAC valido) e `false` para o recusado (a descoberta do USM nao e autenticada): o SERVER so
//! fixa o autenticado (docs/arquitetura/ond03/B7-snmp-engine-id.md).

use tarantula_contracts::snmp_engine::is_valid;

use crate::spool::OrganizationStore;

/// Engines recusados guardados por ativo ate o SERVER confirmar o relato.
const MAX_CHANGED_PER_ASSET: i64 = 8;

/// O engine fixado do ativo: `package_pin` (do pacote verificado) vence; sem ele, o aprendido aqui. Um valor local fora de
/// 5..32 octetos (arquivo adulterado) nao fixa nada.
pub async fn pinned(
    store: &OrganizationStore,
    package_pin: Option<&[u8]>,
    asset_id: &str,
) -> Result<Option<Vec<u8>>, sqlx::Error> {
    if let Some(pin) = package_pin.filter(|pin| is_valid(pin)) {
        return Ok(Some(pin.to_vec()));
    }
    let learned: Option<Vec<u8>> = sqlx::query_scalar(
        "SELECT engine_id FROM snmp_engines WHERE asset_id = ? AND kind = 'learned'",
    )
    .bind(asset_id)
    .fetch_optional(store.pool())
    .await?;
    Ok(learned.filter(|engine| is_valid(engine)))
}

/// Primeiro uso: guarda o engine confirmado quando o ativo ainda nao tem engine fixado (nem do pacote nem local). Devolve
/// se gravou. Um engine ja fixado nunca e trocado aqui.
pub async fn learn(
    store: &OrganizationStore,
    package_pin: Option<&[u8]>,
    asset_id: &str,
    confirmed: &[u8],
) -> Result<bool, sqlx::Error> {
    if !is_valid(confirmed) || pinned(store, package_pin, asset_id).await?.is_some() {
        return Ok(false);
    }
    let result = sqlx::query(
        "INSERT OR IGNORE INTO snmp_engines (asset_id, engine_id, kind) VALUES (?, ?, 'learned')",
    )
    .bind(asset_id)
    .bind(confirmed)
    .execute(store.pool())
    .await?;
    Ok(result.rows_affected() > 0)
}

/// Engine diferente do fixado, recusado: guarda para relatar (no maximo `MAX_CHANGED_PER_ASSET` por ativo; acima disso o
/// engine e descartado, mas o alerta ja existe para o que foi guardado).
pub async fn record_changed(
    store: &OrganizationStore,
    asset_id: &str,
    refused: &[u8],
) -> Result<bool, sqlx::Error> {
    if !is_valid(refused) {
        return Ok(false);
    }
    let result = sqlx::query(
        "INSERT OR IGNORE INTO snmp_engines (asset_id, engine_id, kind) SELECT ?1, ?2, 'changed' \
         WHERE (SELECT count(*) FROM snmp_engines WHERE asset_id = ?1 AND kind = 'changed') < ?3",
    )
    .bind(asset_id)
    .bind(refused)
    .bind(MAX_CHANGED_PER_ASSET)
    .execute(store.pool())
    .await?;
    Ok(result.rows_affected() > 0)
}

/// O que ainda nao foi entregue: `(ativo, engine, autenticado)`, no maximo `limit`, em ordem estavel. `autenticado` e
/// verdadeiro so para o `learned` (visto numa resposta com MAC valido); o `changed` (recusado) vai como `false`.
pub async fn report_batch(
    store: &OrganizationStore,
    limit: u32,
) -> Result<Vec<(String, Vec<u8>, bool)>, sqlx::Error> {
    sqlx::query_as(
        "SELECT asset_id, engine_id, kind = 'learned' FROM snmp_engines WHERE reported = 0 ORDER BY asset_id, engine_id LIMIT ?",
    )
    .bind(i64::from(limit.clamp(1, 128)))
    .fetch_all(store.pool())
    .await
}

/// So depois de o SERVER confirmar a gravacao: o aprendido passa a `reported` (continua fixando o ativo) e o recusado e apagado.
pub async fn mark_reported(
    store: &OrganizationStore,
    sent: &[(String, Vec<u8>, bool)],
) -> Result<(), sqlx::Error> {
    let mut transaction = store.pool().begin().await?;
    for (asset_id, engine, _) in sent {
        sqlx::query("UPDATE snmp_engines SET reported = 1 WHERE asset_id = ? AND engine_id = ? AND kind = 'learned'")
            .bind(asset_id)
            .bind(engine)
            .execute(&mut *transaction)
            .await?;
        sqlx::query(
            "DELETE FROM snmp_engines WHERE asset_id = ? AND engine_id = ? AND kind = 'changed'",
        )
        .bind(asset_id)
        .bind(engine)
        .execute(&mut *transaction)
        .await?;
    }
    transaction.commit().await?;
    Ok(())
}
