# Disco, reserva e retenção local pós-recibo do AGENT (02-T15)

Código: `Tarantula-AGENT/src/storage_guard.rs` (medidor, política, guarda, monitor), `src/spool.rs` (`purge_confirmed`, gate de novas ocorrências, escrita crítica), `migrations/0006_receipt_confirmed_at.sql`, `[storage]` em `src/config.rs`, ligação em `src/supervisor.rs`. Testes: `tests/storage_guard.rs` e testes unitários de `storage_guard.rs`/`config.rs`. Decisões: DEC-025, DEC-083, P-22, P-23 (provisórias e configuráveis).

## Comportamento

| Situação | Efeito |
|---|---|
| Livre `>=` limiar de pausa | `Normal`: agendas reservam novas ocorrências |
| Livre `<` `max(min_free, pause_free_percent do volume)` (padrão: maior entre 1 GiB e 10 %) | `Paused (low_space)`: **nenhuma nova ocorrência** é reservada; execuções já reservadas terminam e seu resultado, recibos e diagnósticos continuam sendo gravados. A agenda não avança: ao retomar, a ocorrência atrasada é coalescida em uma (DEC-085) |
| Livre `>=` limiar de retomada (padrão 15 %; sempre acima da pausa em pelo menos `resume% - pause%` do volume, também em volumes pequenos) | volta a `Normal` (histerese: não oscila entre os dois limiares) |
| Volume não mensurável | `Paused (measure_failed)`: falha fechada |
| ENOSPC físico numa escrita crítica | libera o arquivo de reserva (64 MiB, `state_dir/storage-reserve.bin`, bytes aleatórios para que compressão/deduplicação do volume não o reduzam), repete a escrita **uma** vez e passa a `Paused (reserve_consumed)`. Sem reserva a escrita falha com `StorageFull`, sem falso sucesso |
| Espaço recuperado | recria a reserva **antes** de voltar a `Normal`; o episódio encerrado vira evento `TARANTULA_AGENT_DIAG_V1` (JSON opaco, DEC-083) em cada organização; se a gravação falhar (disco cheio de novo), é repetida a cada ciclo |

Nunca se descarta pendência para abrir espaço (DEC-025). A única remoção é a purga abaixo.

## Retenção local (P-22)

`OrganizationStore::purge_confirmed(retenção, agora)` roda no monitor (a cada 5 min, também com o volume pausado) **somente com tempo UTC comprovado** (sem amostra autenticada nada é purgado). Remove um evento se, e somente se: existe recibo, o recibo cifrado reabre (AEAD com a chave da organização, AAD organização/evento/hash), tem o formato esperado e o instante dele coincide com a coluna de seleção `confirmed_at_unix`, e `committed_at <= agora - retenção` (padrão 7 dias, limite inclusivo). A exclusão apaga o recibo e o evento na mesma transação. Recibo forjado, ilegível ou com a coluna adulterada fica intacto e é contado em `skipped_invalid`. Recibos anteriores à migração 0006 têm a coluna preenchida pela própria purga (a partir do recibo cifrado). Depois da purga: `incremental_vacuum` e `wal_checkpoint(TRUNCATE)` devolvem páginas ao volume (bases novas usam `auto_vacuum=INCREMENTAL`; uma base antiga reutiliza as páginas livres, mas o arquivo não encolhe).

A idade usa o instante de commit central contido no recibo autenticado (mesma base de DEC-027), comparado ao tempo local comprovado. Relógio do SERVER adiantado atrasa a purga; atrasado a antecipa (o dado já está confirmado centralmente).

## Configuração (`[storage]`, tudo opcional)

```toml
[storage]
min_free_mib = 1024          # piso absoluto de pausa (>= critical_reserve_mib)
pause_free_percent = 10      # 1..=50
resume_free_percent = 15     # pause+1..=90
critical_reserve_mib = 64    # 1..=1024
local_retention_days = 7     # 1..=3650
check_interval_seconds = 10  # 1..=3600
```

Valor fora da faixa recusa o arquivo (código 3, mensagem `storage.<campo>: motivo`); chave desconhecida também.

## Estado consultável

`StorageGuard::snapshot()` devolve estado, causa, espaço medido, limiares, presença da reserva e número de transições; a guarda também emite os logs estruturados `storage_paused`, `storage_resumed`, `storage_reserve_released`, `storage_purged`, `storage_purge_failed`, `storage_diagnostic_recorded`, `storage_diagnostic_deferred`. Ainda não há comando `status`/`diag` nem campo no heartbeat (ver propostas no relatório da trilha).

## Provas

Executado no Windows: testes unitários e `tests/storage_guard.rs` com medidor injetado (`ManualSpaceMeter`); disco cheio por `PRAGMA max_page_count`. Executado no Linux (Podman, `tools/agent-linux-test.py` monta um tmpfs de 16 MiB em `TARANTULA_TEST_SMALL_VOLUME`): ENOSPC físico real (reserva liberada, escrita crítica concluída, escrita seguinte recusada, pendências intactas, retomada, reserva recriada, episódio registrado). No Windows esse teste só passa por injeção do medidor (não há volume pequeno automatizado).

Não executado: volume pequeno real no Windows (VHD), Windows Server, cotas por organização (não há valor aprovado; a política atua por volume), desempenho da purga com milhões de linhas, `statvfs` em NFS/overlay com cotas.

## Revisão do Sênior (M2, M3, M5, B1, B4, B5)

- **M2**: `enqueue` (coleta nova, inclusive `record_tcp_status` fora da agenda) respeita a pausa e devolve `SpoolError::StoragePaused` sem tocar na reserva. `enqueue_critical` (diagnóstico, reposição da âncora) e `apply_receipt` continuam com o volume pausado e usam a reserva em ENOSPC (única repetição, em `StorageGuard::critical`).
- **M3**: `allows_new_work()` lê o estado em cache; a reserva de ocorrências o consulta **antes** de abrir a transação. Quem mede é o monitor (`maintain`: `evaluate` + recriação da reserva de 64 MiB em `spawn_blocking`, fora da trava de estado e de qualquer transação). `evaluate` só mede e faz `stat`. Consequência: o estado pode atrasar até `check_interval_seconds` (10 s); a escrita crítica em ENOSPC continua libertando a reserva na hora.
- **M5**: a purga apaga um lote (até 256) por transação (um `fsync` por lote). `pending()` filtra no SQL os eventos com recibo retido; os recibos são reabertos (AEAD) **uma vez por processo** (em lotes de 512) para que um recibo adulterado continue sem confirmar evento em silêncio; os novos entram autenticados por `apply_receipt`.
- **B1**: `apply_receipt` recusa `committed_at_unix_seconds` anterior a 2020-01-01 (`MIN_RECEIPT_COMMIT_UNIX`), inclusive zero e negativos.
- **B4**: no máximo 8 diagnósticos não gravados por organização (os mais antigos caem) e o aviso `storage_diagnostic_deferred` se repete no máximo a cada 10 min por organização. A tentativa de purga conta antes de consultar a hora (uma consulta por 5 min, mesmo sem tempo comprovado).
- **B5**: `f_frsize == 0` usa `f_bsize`; o comentário "respeita cota" vale só no Windows.

## Dívida registrada (não feita)

- **M4 — cotas por organização**: aguardam valor de produto; hoje só limiares por volume.
- Campos de armazenamento no heartbeat (`HeartbeatLoad`): mudança de protocolo (G1), decisão do Gerente.
- `[storage]` ainda não consta de `agent-servico.md` (arquivo de outra trilha).

## Limites conhecidos

- O episódio em curso não é persistido entre reinícios: se o processo morre pausado, o diagnóstico daquele episódio se perde (ao reiniciar ainda pausado começa outro).
- Linhas de `status_schedule_runs` concluídas continuam existindo após a purga do evento (metadados pequenos, cifrados).
- A reserva pressupõe que o sistema de arquivos aloca de fato o que é escrito.
