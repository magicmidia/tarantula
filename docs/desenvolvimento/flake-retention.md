# Flake de `retention`: a purga global de ativos excluídos disputada entre testes

Trilha FLAKE, 13/11/2026. Diagnóstico do teste `retention::a_deleted_asset_with_many_records_is_cleaned_in_bounded_steps` (e de dois irmãos), que falhava de forma intermitente em execuções completas e passava isolado.

## Sintoma

Falha sempre na **última** asserção do teste, não na dos passos limitados:

```
assertion failed: !asset_row_exists(&lab, &asset).await      (tests/retention.rs:2688)
```

O vetor de passos (`removed == [10, 10, 5]`, a asserção que prova a limpeza em passos limitados) **passou em todas as falhas observadas**. O produto não tem defeito de limite ou de atomicidade nesse caminho.

## Causa raiz (evidência)

`tarantula.purge_deleted_assets` (0451) é global: olha o banco inteiro e escolhe os candidatos com `FOR UPDATE OF asset SKIP LOCKED`. Os testes de `retention.rs` rodam em paralelo no mesmo banco, e quatro deles apagam um ativo (100 dias) e chamam a purga global (`a_deleted_asset_with_many_records...`, `a_deleted_asset_with_no_version_but_leftovers...`, `the_history_of_a_deleted_asset...`, `the_purge_of_deleted_assets_leaves_a_suspended...`). Quando a limpeza do ativo termina, ele passa a ser candidato para qualquer purga em andamento: se outra purga (de outro teste) o escolhe primeiro, ela segura a linha até confirmar e a purga do teste **pula** o ativo (devolve 0) e ainda o vê até o outro confirmar. Não há relógio, passo, `statement_timeout`, autovacuum nem worker de retenção envolvidos (o teste do agendador roda sozinho, pelo portão `GATE`).

Provas:

1. **Instrumentação** (versão temporária do teste, descartada): na falha, `purged_by_me=0` e o ativo **desaparecia sozinho em menos de 2 s** (`exists_after_2s=false`), em 3 de 3 falhas; só outra purga poderia tê-lo removido.
2. **Reprodução determinística** (teste temporário, descartado): uma transação aberta executa `SELECT tarantula.purge_deleted_assets(500)` (pega e apaga o ativo, sem confirmar); a purga do teste devolve `0` e o ativo ainda existe; após o `COMMIT` da outra, some. Saída: `PROBE theirs=1 mine=0 still_exists_while_other_open=true exists_after_commit=false`.
3. **Irmão com a mesma assinatura**: `a_deleted_asset_with_no_version_but_leftovers_is_cleaned_so_it_can_be_purged` falhou 1 vez em 30 em `assert!(purge_deleted_assets(..) >= 1)` (a outra purga levou o ativo; a do teste devolveu 0).

## Correção

Só no teste (`Tarantula-SERVER/tests/retention.rs`): `PURGE_TURN`, um `tokio::sync::Mutex` como o de `assets_lifecycle.rs`, tomado pelos quatro testes acima **depois** de `Lab::new` (o portão). Antes dele haveria deadlock: o teste com a vez esperaria o portão atrás do escritor (o teste do agendador), que espera os leitores, que podem esperar a vez. Nenhuma asserção foi enfraquecida; o produto não mudou.

Segunda intermitência, descoberta na medição (pré-existente, mesma suíte): `the_scheduler_applies_the_policy_by_itself_and_stops_when_asked` conferia `!file_exists(...)` logo depois de ver a versão sumir do banco. A versão sai na primeira transação da execução e o arquivo na fase seguinte (`remove_files`, depois do `COMMIT`), então um poll podia ver a linha ausente e o arquivo ainda presente (3 de 30 execuções, `retention.rs:1325`, na rodada só com `PURGE_TURN`; não apareceu nas 60 execuções anteriores, então é uma taxa baixa e sensível à carga, mas a ordem do código a explica). O teste agora espera o arquivo sumir (até 30 s) antes de afirmar que sumiu.

## Antes e depois (mesma carga)

Protocolo: o binário `retention` completo (47 testes), 3 processos em paralelo contra o mesmo cluster descartável (Podman, PostgreSQL 18.6, loopback), um banco **novo** (clone do modelo, `tarantula_flake_test_*`) por execução, 10 execuções em cada um, 30 por rodada.

| Rodada | Execuções | Falhas | Onde |
|---|---|---|---|
| Antes (teste original) | 30 | 6 | 5 em `...many_records...` (`:2688`), 1 em `...leftovers_is_cleaned...` (`:1508`) |
| Depois só de `PURGE_TURN` | 30 | 3 | as 3 em `the_scheduler_applies...` (`:1325`), nenhuma nos quatro testes da purga |
| Depois de `PURGE_TURN` + espera do arquivo (duas rodadas) | 60 | 0 | |

Uma medição anterior, em bancos reaproveitados entre execuções (acumulando organizações), deu a mesma taxa: 6 falhas em 30, todas `:2688`. Isolado (só esse teste), passou 5 de 5; o binário completo, sozinho e em série, falhou 1 de 6: a falha exige outra purga concorrente.

Aviso de medição: reaproveitar o mesmo banco por muitas execuções faz o teste do agendador estourar o prazo de parada (cada ciclo percorre todas as organizações acumuladas). Não é defeito: o `verificar.py` usa um banco novo por execução.

## Mutação

O limite do passo é o argumento `remaining` (= `p_max_versions`) de `retention_clean_gone_asset` e o `LIMIT p_limit` dentro dela. Aplicadas por `CREATE OR REPLACE` em clones descartáveis (sem editar migração) e rodando o teste corrigido:

| Mutação | Resultado |
|---|---|
| Controle (rotinas originais) | passa |
| M1: `purge_config_history` chama a limpeza com `1000` em vez de `remaining` | **falha**: `left: [25]`, `right: [10, 10, 5]` |
| M2: `retention_clean_gone_asset` sem `LIMIT p_limit` | **falha**: `left: [25]`, `right: [10, 10, 5]` |

## Limites desta investigação

- Medido num Windows com o Podman local e carga de outros agentes na mesma máquina: os tempos absolutos variam; a comparação vale pelo mesmo protocolo.
- Os outros flakes conhecidos (40P01 em `models`, `recovery_material`, `account_recovery`) **não** foram investigados aqui.
- Outras suítes que chamam a purga global (`assets_lifecycle`, `credential_profiles`, `transport_policy`) rodam como binários em sequência neste cluster; a disputa só existe entre testes do mesmo binário.

Com a correção, `python -X utf8 tools/verificar.py run --afetados` (slot de build `e3b`): `RESUMO: VERDE | passou 47, falhou 0, ignorado 0` (fmt e clippy do server ok), 13/11/2026.
