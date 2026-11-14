> Parte do [CONTRATO-OND-03](../CONTRATO-OND-03.md) (índice, convenções comuns e estado por tarefa). Um arquivo por tarefa: trilhas paralelas editam arquivos diferentes.

## Disco cheio e jobs de coleta (03-T5b)

Trilha `FULLVOL`, slot de build `e3b`, 14/11/2026. Fontes: [DECISOES](../../DECISOES.md) DEC-025 (falta de espaço no AGENT preserva resultados não sincronizados, pausa novas coletas que precisem de espaço e sinaliza; nunca descarta pendência antiga); [agent-disco.md](../../desenvolvimento/agent-disco.md) (02-T15); achado 2 do aceite da ACE34 em [laboratorio-3-13-11-2026](../../desenvolvimento/homologacao/laboratorio-3-13-11-2026.md). Código: `Tarantula-AGENT/src/jobs.rs` (`storage_refusal`, `insert_started`, `set_collected`, `close_failed`), `Tarantula-AGENT/src/spool.rs` (`critical` passa a `pub(crate)`). Sem dependência nova, sem migração, **sem mudança de protocolo nem de contrato**: o código `storage_full` já existia (o SERVER o aceitava em `JobFinish` desde a 03-T13) e o heartbeat continua sem estado de armazenamento (dívida de G1, abaixo).

### O problema (provado)

Com o volume do AGENT **100% cheio** (0 byte livre), a coleta pedida ficava `running` no SERVER, sem `failed` e sem `completed`, até o lease vencer (o job virava `uncertain`); com o volume apenas abaixo do limiar a guarda pausava e o job terminava `failed storage_full`.

Causa, em `take` (`jobs.rs`): o SERVER já confirmou `JobStart` quando o AGENT grava a linha local do job (`insert_started`). Com ENOSPC o `INSERT` falhava e o ramo `local_state_unavailable` apenas **registrava um log e voltava** sem dizer nada ao SERVER ("o lease vence e o job fica incerto"). A guarda de armazenamento (`allows_new_work`) só era consultada na criação de ocorrências de agenda e no armazenamento de artefatos (`ArtifactStore::put`), nunca na entrada de um job entregue pelo SERVER; assim, com a guarda pausada o job ainda tocava o equipamento e só falhava na gravação do artefato. Existiam ainda dois pontos que engoliam o erro: `set_collected` (fim do job em execução: `let _ = ...`) e a falta de uso da reserva crítica nesse fim.

Prova da causa (antes da correção), teste `jobs_e2e` com SERVER real, PostgreSQL descartável e o estado do AGENT num **tmpfs de 16 MiB** (Podman, `--network host`, banco `tarantula_fullvol_e2e`, volume de build `tarantula_fullvol_target`): os dois testes novos falharam com `state=running code=None` e o log do AGENT mostrava `job_not_started ... reason=local_state_unavailable`, em ambas as variantes (guarda já pausada e guarda ainda `Normal`).

### Comportamento (contrato local)

| Situação | Efeito |
|---|---|
| Guarda **pausada** (`low_space`, `reserve_consumed`, `measure_failed`...) quando o SERVER entrega um job de coleta (config, fatos, vizinhos) | `storage_refusal` o fecha **antes** de cofre, SERVER e equipamento: `JobFinish` `failed` com código `storage_full` e relatório de falha (o ativo mostra `collection_failed`). Nenhuma linha local, nenhuma conexão ao equipamento |
| Volume encheu entre a última medição da guarda (até `check_interval_seconds`) e o início do job | `insert_started` devolve `StorageFull`; o AGENT fecha o job `failed` com `storage_full` na mesma sessão (o equipamento não foi tocado, a falha é certa). Outro erro local continua `local_state_unavailable` (o lease vence; incerto) |
| Job **em execução** quando o volume enche | `set_collected` (fim do job) usa a escrita crítica da guarda: libera a reserva (64 MiB), repete uma vez e grava o resultado/falha. Sem reserva e sem espaço a escrita falha de forma **visível** (log `job_collected` com `kept=false`, nível erro) e a linha fica `started`; `recover` a fecha como incerta na próxima sessão com espaço |
| Espaço devolvido | a guarda retoma (histerese, reserva recriada) e a coleta seguinte conclui; nada ficou preso |

Nada que possa ser sincronizado é descartado: a recusa não escreve nada, e a escrita crítica só acrescenta. Artefatos pendentes de jobs gravados e eventos não sincronizados continuam intactos (DEC-025; a purga continua só pós-recibo). A única remoção nova são as cópias de um fim de job que **não** pôde ser gravado: nenhum relatório as nomeia, são sobra e não resultado à espera do SERVER (mesma regra do `store_result` quando uma das três falha).

Ao encontrar o volume cheio no início (`StorageFull`), o AGENT chama `StorageGuard::evaluate` para que os demais jobs da mesma oferta falhem no portão, sem esperar a próxima medição do monitor (até 10 s).

### Provas

- Linux, volume pequeno real (ENOSPC físico): `jobs_e2e::a_volume_full_to_the_last_byte_fails_the_job_visibly_and_it_recovers`, `jobs_e2e::a_volume_that_filled_before_the_guard_noticed_fails_the_job_visibly_too` (controle positivo: com espaço a coleta completa e entra na história; depois do enchimento o job termina `failed storage_full` no SERVER, nenhuma versão nasce, a versão anterior permanece; liberado o espaço a guarda retoma e a coleta seguinte completa) e o teste de biblioteca `jobs::tests::the_end_of_a_running_job_survives_a_physically_full_volume` (a escrita do fim de um job em execução usa a reserva).
- Windows (injeção): `jobs::tests::a_paused_volume_refuses_the_job_with_storage_full_and_a_volume_with_room_does_not` e `jobs::tests::the_start_of_a_job_on_a_full_database_is_storage_full_and_earlier_rows_stay` (`PRAGMA max_page_count`); `jobs_e2e::a_full_disk_is_a_visible_failure_and_nothing_is_lost_or_pretended` (guarda pausada por medidor manual: `failed storage_full` na primeira sessão, equipamento intocado).

### Limites e dívidas (não resolvidos aqui)

- **Heartbeat sem estado de armazenamento** (achado 2 da ACE34): o SERVER continua vendo o disco cheio só pelo job `failed`/`last_attempt`; um ativo de coleta **só agendada** não tem job pedido. Exige mudar o protocolo (G1); decisão do Gerente.
- **Descoberta, verificação de porta e `change.apply`** já consultam a guarda (`Tarantula-AGENT/src/jobs/discovery.rs:620-626`, `src/jobs/port_check.rs:96-101`, `src/jobs/change.rs:272-275`), mas com o volume pausado **esperam/adiam** sem falha visível (`Refusal::Wait("storage_paused")`; em `change.rs` o `storage_paused` não é recusa, ver o cabeçalho do módulo): o mesmo "sem conclusão" para esses tipos, mantido de propósito aqui (outra conversa, outro contrato). Não foram exercitados com o volume cheio. Decisão do Gerente: falhar visível como a coleta, ou manter a espera.
- `src/jobs/discovery.rs:489-500` tem a mesma lacuna do `local_state_unavailable`: a linha local não grava e o ramo só avisa por log (`waits(...)`), sem dizer ao SERVER.
- `measure_failed` (volume não mensurável) chega ao SERVER como `storage_full`: o código é o único do contrato para falta de armazenamento e a causa fina só aparece no log do AGENT (`storage_paused`, campo `cause`).
- Se nem a reserva basta para gravar o fim do job, **perde-se só o resultado em memória**: os artefatos mantidos para ele são descartados na hora (`set_collected`, M1 da revisão do Sênior; senão ficariam `pending` órfãos com o disco cheio), a linha fica `started` e vira incerta no próximo `recover` (código `agent_restarted`). Não há fila em memória de reenvio; seria desenho novo.
- O `set_stopped` que falha (job que perdeu o lease) não descarta os artefatos: o `release_closed` os libera quando a linha for `stopped`.
- Disco cheio no Windows (VHD pequeno, Windows Server) continua não executado; o ENOSPC físico é o de tmpfs no Linux.

### Mutações (8, todas mortas; arquivo restaurado e conferido por hash)

| # | Mutação em `jobs.rs` | Quem a mata |
|---|---|---|
| A | `storage_refusal` nunca recusa (guarda desligada) | `a_paused_volume_refuses_...` e `jobs_e2e::a_full_disk_...` |
| B | `storage_refusal` recusa com a guarda `Normal` (filtro invertido) | `a_paused_volume_refuses_...` |
| C | `Err(StorageFull)` do `insert_started` volta ao ramo silencioso | só a variante "guarda ainda `Normal`" do e2e físico (Linux), que exige o log `job_not_started` com `reason=storage_full`, o equipamento intocado e o job `failed`; a variante com a guarda pausada exige `job_failed_before_start` com o mesmo motivo (a recusa vem antes). Se o INSERT couber no WAL, o job começa e falha mais tarde: o teste não aceita isso, exige o mesmo contrato |
| D | `set_collected` sem a escrita crítica | só o teste de biblioteca físico (Linux): sem a reserva a escrita falha |
| E | `insert_started` devolve `Ok(true)` para linha ainda aberta | `the_start_of_a_job_on_a_full_database_...` (controle `Ok(false)`) |
| F | `close_failed` fecha como `Uncertain` em vez de `Failed` | `jobs_e2e::a_full_disk_...` (e outros 2 testes do mesmo ramo) |
| G | `set_collected` não descarta as cópias quando o fim não grava (M1) | `the_artifacts_of_an_end_the_volume_could_not_keep_are_not_left_pending` (controle: gravado, as cópias ficam `pending`) |
| H | o `StorageFull` no início não chama `guard.evaluate()` (B2) | e2e físico, variante "guarda ainda `Normal`": exige a guarda `Paused` logo após a falha |

### Verificação (14/11/2026)

- `python -X utf8 tools/verificar.py run --afetados` (Windows, perfil `dev`): resumo em `.local/verificar/ultimo.md` (não versionado) e no relatório da trilha.
- Linux (Podman, tmpfs de 16 MiB, `--network host` para o PostgreSQL descartável): `--lib --test jobs_e2e -- a_volume the_end_of_a_running` passa 4 testes (2 de biblioteca, 2 de ponta a ponta; refeito após a revisão do Sênior, com `verificar --afetados`: `VERDE COM RESSALVAS | passou 831, falhou 0`); antes da correção os 2 de ponta a ponta falhavam com `state=running` e o log `job_not_started ... local_state_unavailable`.
- Contêineres e bancos desta trilha: banco `tarantula_fullvol_e2e` (removido ao fim de cada execução) e volume de build `tarantula_fullvol_target` (cache; remover com `podman volume rm tarantula_fullvol_target`).
- Flake observado, **não** causado por esta trilha: `jobs::kind_tests::a_terminal_frame_that_was_not_negotiated_is_a_counted_protocol_error` falhou uma vez numa execução do `verificar` (contador global `protocol_errors()` lido por testes concorrentes) e passou em 3 execuções seguintes da biblioteca (277/277).
