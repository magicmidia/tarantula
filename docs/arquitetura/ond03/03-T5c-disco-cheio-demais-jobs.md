> Parte do [CONTRATO-OND-03](../CONTRATO-OND-03.md) (índice, convenções comuns e estado por tarefa). Um arquivo por tarefa: trilhas paralelas editam arquivos diferentes.

## Disco cheio: descoberta, verificação de porta e `change.apply` (03-T5c)

Trilha `FULL2`, slot de build `e3b`, 14/11/2026. Continuação da [03-T5b](03-T5b-disco-cheio-job.md), que fez a **coleta** falhar visível (`failed storage_full`). Decisão do usuário: com o volume cheio, descoberta, `port.check` e `change.apply` **não esperam mais sem conclusão**; falham com `storage_full` visível ao SERVER, sem tocar o equipamento e sem descartar pendência antiga (DEC-025). Fontes: [DECISOES](../../DECISOES.md) DEC-025/DEC-036; [agent-disco.md](../../desenvolvimento/agent-disco.md).

### O problema (antes)

A guarda de armazenamento (`allows_new_work`) já era consultada pelos três tipos, mas a resposta era **esperar**: descoberta e `port.check` devolviam `Refusal::Wait("storage_paused")` / `waits("storage_paused")` (nada dito ao SERVER; a lease vence e a oferta volta), e `change.apply` tratava o disco pausado como **adiamento** do gate (`Decision::Defer("storage_paused")`, 04-T6: a mudança fica na lista de espera em memória e é decidida de novo a cada sessão). Para o operador: uma execução "pendente" para sempre. Havia ainda duas lacunas que engoliam o erro depois do `JobStart`: a descoberta não gravava a linha local (`insert_run` falhava com ENOSPC e o ramo só registrava log) e a mudança não gravava a intenção (`intent_log::record` falhava e o executor parava sem relatório, o que deixa o job `running` e o SERVER o torna `uncertain` com alerta `change_uncertain` por uma escrita que nunca aconteceu).

### Comportamento (contrato local)

| Tipo | Situação | Efeito |
|---|---|---|
| `discovery.run` | guarda pausada ao receber o job | `JobFinish` `failed` com código `storage_full`, sem relatório, **antes** de `JobStart`, pacote, credencial e soquetes. Nenhuma linha local |
| `discovery.run` | o volume encheu depois do gate (guarda ainda `Normal`): `JobStart` foi aceito e `insert_run` devolve `StorageFull` | `JobFinish failed storage_full` na mesma sessão (nada foi sondado); a guarda é reavaliada na hora. Outro erro local continua `local_state_unavailable` (a lease vence; incerto) |
| `port.check` | guarda pausada | `JobFinish failed storage_full` antes de `JobStart` e de qualquer soquete. (O `port.check` não guarda nada localmente; é trabalho novo e a resposta tem de ser visível) |
| `change.apply` | guarda pausada no gate | **recusa terminal** `storage_full` (`write_gate::decide`, passo 8, depois de escopo/pacote/replay/modelo/transporte/offline/tempo): `change_intents` ganha a linha `refused` com o relatório `TARANTULA_AGENT_CHANGE_RESULT_V1` (`outcome=refused`, `refusal_code=storage_full`, 0 comandos), enviado na mesma sessão (ou na próxima, se não houver sessão); nada é aberto no equipamento e **a autorização não é gasta** |
| `change.apply` | o volume encheu depois do gate: `intent_log::record` devolve `StorageFull` (a leitura prévia já ocorreu; nenhum byte foi escrito) | `Stop::Refused("storage_full")` e a mesma recusa. Antes: `Stop::Storage`, sem relatório |
| `change.apply` | mudança que esperava por tempo/sessão e acha o volume pausado na nova decisão | recusa `storage_full` (a espera por `time_untrusted`/`not_yet_valid` continua adiamento, DEC-036) |

A gravação da recusa tem **duas variantes** (revisão do Sênior): `intent_log::record_refusal_with_reserve` é **escrita crítica** (`OrganizationStore::critical`: com o volume fisicamente cheio libera a reserva da guarda, 64 MiB, e repete uma vez, como o fim de um job de coleta da 03-T5b) e é usada só pelas recusas decididas **dentro da tarefa**, depois do `JobStart` confirmado (`refuse_in_task`), porque uma recusa perdida ali vira silêncio e o SERVER a lê como `uncertain` na lease; `intent_log::record_refusal` é escrita comum e serve às recusas **do gate** (antes do `JobStart`): se uma delas não se grava o job continua entregue e o SERVER o fecha `failed(delivery_expired)`, nunca `uncertain`, então não gasta a reserva (compartilhada e finita). Depois de `StorageFull` na tarefa o AGENT chama `StorageGuard::evaluate`, como a descoberta, para que os próximos jobs falhem no portão.

Nada que possa ser sincronizado é descartado: a recusa só acrescenta uma linha; as pendências de artefatos, eventos, lotes de descoberta e relatórios anteriores continuam intactas (teste com um lote de descoberta pendente).

### Mudança de contrato (fora da pasta do AGENT; mínima e aditiva)

Para o SERVER aceitar o relatório e mostrar o código, três listas fechadas ganharam `storage_full` (sem migração: as colunas só exigem `^[a-z][a-z0-9_]{0,47}$`):

- `Tarantula-SERVER/crates/contracts/src/change.rs`: `REFUSAL_CODES` 17 → 18. **Sem isso o relatório da recusa seria `Rejected` (`parse_report`) e, como "um relatório recusado nunca fecha o job de uma mudança" (`changes::finish_job`), o job ficaria à espera da lease**.
- `Tarantula-SERVER/src/discovery.rs` e `src/port_checks.rs`: `FAILURE_CODES` ganhou `storage_full`; sem isso o SERVER lia o código como `agent_failed` (a falha era visível, mas sem a causa).

**SERVER e AGENT saem juntos (skew, aprovado pelo Sênior):** um SERVER anterior a esta mudança continua aceitando o AGENT novo para descoberta/`port.check` (código lido como `agent_failed`, ainda visível), mas **recusa o relatório de `change.apply` com `storage_full`** (`Rejected`; "relatório recusado nunca fecha o job de mudança"): com SERVER antigo + AGENT novo a mudança recusada por disco vira `failed(delivery_expired)` (recusa no gate) ou `uncertain` espúrio com alerta (recusa dentro da tarefa) quando a lease vence. O contrato não mudou de versão porque o vocabulário é aditivo: a implantação não pode atualizar o AGENT antes do SERVER. Dívida de versionamento do vocabulário (abaixo).

### `change_uncertain` espúrio: conferido

`change_uncertain` nasce de um job `started` que não conclui (`uncertain`) ou de um relatório `uncertain`. Nos dois caminhos desta tarefa o SERVER recebe um **relatório `refused`**: o job e a mudança fecham `failed`/`storage_full`, alerta `change_failed` de severidade `medium` ("nada teve efeito"), nunca `uncertain`. Prova com SERVER real: `jobs_e2e::a_paused_volume_fails_the_change_with_storage_full_and_the_server_never_sees_it_uncertain` (`changes.state='failed'`, `state_code='storage_full'`, job `failed`, relatório `receipted`). **Limite honesto**: se a recusa decidida **dentro da tarefa** (depois do `JobStart`) não puder ser gravada nem com a reserva (disco 100 % cheio e reserva já consumida), o resultado se perde (log `change_refusal_not_recorded`, nível erro) e o SERVER, que viu o `JobStart`, torna o job `uncertain` quando a lease vence: é a dupla falha que esta tarefa não resolve (ver dívidas). Recusa no gate (antes do `JobStart`) que não grave não gera `uncertain`: o job continua entregue e a janela do SERVER o fecha `failed(delivery_expired)` (04-T5, regra 2/3).

### Heartbeat com o estado de armazenamento: **não feito** (decisão do Gerente)

`AgentHeartbeat` (`protocol/agent_session.proto`) só carrega `boot_id` e `sequence`; não há `HeartbeatLoad`. Fazer o SERVER **ver** o estado do volume (cheio/pausado) sem depender de um job pedido exige (1) campo novo no proto (aditivo e compatível na rede, mas é mudança de contrato e passa pelos testes de compatibilidade `agent_session_pre_ond05.proto`), (2) coluna/tabela no SERVER para guardar o último estado por AGENT (**migração**) e (3) exposição na API/OpenAPI e na tela. Tudo isso foi vetado nesta tarefa. Opções para decidir: **A)** campo opcional `storage_state` (enum `normal|paused`) + `paused_cause` no `AgentHeartbeat`, coluna em `agent_instances` (migração 0530) e alerta `agent_storage_paused`; **B)** reaproveitar o canal de eventos de log do AGENT (`LogBatch`, já aditivo e sem resposta): emitir `storage_paused`/`storage_resumed` (códigos que já existem) e o SERVER derivar o alerta do log, sem proto novo nem migração de estado, ao custo de ser *best effort*. Recomendação: B primeiro (zero contrato), A se o alerta precisar ser garantido. Com esta tarefa um ativo de coleta **só agendada** continua sem sinal no SERVER enquanto o volume estiver cheio. **Dívida registrada, decisão pendente do Gerente:** a opção B (via `LogBatch`, *best effort*) seria o primeiro passo; nada foi implementado nesta tarefa.

**Dívida de rótulo (WEB, não tocada):** `storage_full` não tem rótulo em PT-BR nas telas que mostram o código de falha de descoberta e de verificação de porta (`PortCheck.vue`, `runs.ts`); aparece o código cru. Quem mexer na WEB acrescenta o rótulo (por exemplo "Volume do AGENT cheio").

### Provas

Executado no Windows (injeção: medidor manual e `PRAGMA max_page_count`):

- `write_gate::a_paused_disk_refuses_with_storage_full_and_a_freed_one_runs` (decisão pura, com controle positivo e a ordem: escopo antes do espaço).
- `change_executor::tests::a_full_volume_at_the_intent_is_a_refusal_and_other_storage_errors_are_not` (mapeamento da falha da intenção).
- `intent_log::tests::a_full_database_is_storage_full_for_the_intent_and_the_refusal_and_earlier_rows_stay`.
- `change_e2e::a_paused_disk_refuses_the_write_with_storage_full_and_a_freed_one_runs_a_new_change` (AGENT inteiro, sem SERVER: relatório `refused/storage_full` mantido, nenhum soquete, autorização não gasta, a mudança recusada nunca roda sozinha ao voltar o espaço, uma mudança nova roda).
- `discovery_tests::a_paused_volume_fails_discovery_and_port_check_with_storage_full_before_anything_opens` e `…a_database_that_filled_after_the_gate_fails_the_discovery_with_storage_full` (SERVER simulado em gRPC; zero conexões nos listeners de controle; lote pendente de uma execução anterior intacto; retomada).
- `jobs_e2e::a_paused_volume_fails_the_change_with_storage_full_and_the_server_never_sees_it_uncertain` (SERVER real e PostgreSQL descartável).
- `jobs_e2e::a_volume_that_fills_after_the_gate_refuses_the_change_inside_the_task_and_it_is_never_uncertain` (SERVER real; o volume enche **depois** do gate: a tabela de usos fica sem espaço, o `record` da intenção devolve `StorageFull`, a recusa é gravada dentro da tarefa e o relatório chega na sessão seguinte; mudança e job `failed/storage_full`, nunca `uncertain`; a guarda aprende `Paused`). Ficou em `jobs_e2e` e não em `change_e2e` porque "recebido como `failed`" exige o SERVER; para isso `limit_pages_for_test`/`page_count_for_test` passaram a existir também com a feature `diagnostics` (`spool.rs`, só o atributo `cfg`, como os demais ganchos de teste).
- `write_gate::a_paused_disk_is_judged_after_the_time_and_never_hides_it` (ordem do passo 8: tempo não comprovado → `Defer(time_untrusted)`, vencida → `Refuse(expired)`, janela futura → `Defer(not_yet_valid)`, cada uma com e sem disco pausado).
- SERVER: `contracts::change::tests` (relatório com `storage_full` aceito; `storage_paused` continua fora), `discovery_agent` e `port_checks` (falha com `storage_full` guardada com o próprio código, não `agent_failed`).

Linux (ENOSPC físico, tmpfs 16 MiB): `intent_log::tests::the_refusal_of_a_change_survives_a_physically_full_volume` (controle com espaço; com o volume cheio a recusa usa a reserva; sem reserva e sem espaço o erro é `StorageFull`, sem falso sucesso).

### Documentos de outras tarefas e testes antigos

- [04-T6](../ond04/04-T6-executor-agente.md) (gate na etapa 1, `refusal_code` na etapa 2, teste 7b, "Adiamento não persistido") e [04-T5](../ond04/04-T5-mudancas.md) (linha `prepared → failed` e regra 5) diziam que `storage_paused` **adia** e "nunca é relatado". **Reescritos nesta revisão** (decisão do usuário): o disco pausado é recusa terminal `storage_full`; só `time_untrusted` e `not_yet_valid` adiam. A ordem foi fixada em teste: o disco é julgado **depois** do tempo (`write_gate::a_paused_disk_is_judged_after_the_time_and_never_hides_it`).
- O teste antigo `change_e2e::a_paused_disk_defers_the_write_and_a_freed_one_runs_it` afirmava o adiamento; foi reescrito (não enfraquecido: o novo exige a recusa, o relatório e o controle positivo).

### Limites e dívidas

- **Dupla falha**: recusa dentro da tarefa (depois do `JobStart`) com o disco 100 % cheio **e** a reserva já consumida não se grava; o SERVER o vê `uncertain` na lease. Fechar isso pediria o envio do `JobFinish` a partir da própria tarefa (sem sessão hoje) ou uma fila em memória: desenho novo.
- `set_report` (o relatório de uma mudança que **já escreveu** e concluiu) continua escrita comum: com o disco cheio entre o fim da escrita e a gravação do relatório, `recover` sela o relatório na próxima passagem (a intenção final está gravada) e o SERVER vê o resultado verdadeiro depois; não é `uncertain` espúrio, mas é tardio. Não alterado.
- O vocabulário `storage_full` entra em três listas fechadas do SERVER sem versão de protocolo (aditivo). Um SERVER antigo recusa o relatório de mudança com esse código.
- `measure_failed` (volume não mensurável) chega como `storage_full` (a causa fina só no log do AGENT), igual à 03-T5b.
- Descoberta: o fim da execução e os lotes (`SpoolSink`) já usam o caminho que não descarta; um volume que enche **durante** a varredura é tratado pela 05-T3 (lotes perdidos contados), não por esta tarefa.
- Windows (VHD pequeno), Windows Server: não executado; o ENOSPC físico é o do tmpfs no Linux.

### Mutações (8, todas mortas; arquivo restaurado e conferido por hash)

| # | Mutação | Quem a mata |
|---|---|---|
| M1 | `prepare_discovery`: a recusa por disco volta a `Refusal::Wait("storage_paused")` | `discovery_tests::a_paused_volume_fails_discovery_and_port_check_…` (o job `job-full` não é fechado) |
| M2 | `take_port_check`: a recusa por disco removida (`if false`) | o mesmo teste (o `p-full` completa em vez de falhar) |
| M3 | `write_gate::decide`, passo 8: volta a `Defer("storage_paused")` | `write_gate::a_paused_disk_refuses_…` e `change_e2e::a_paused_disk_refuses_the_write_…` |
| M4 | `take_discovery`: o ramo `StorageFull` do `insert_run` volta ao silêncio | `discovery_tests::a_database_that_filled_after_the_gate_…` (a execução não é fechada) |
| M5 | `stop_of_intent_error`: `StorageFull` volta a `Stop::Storage` | `change_executor::tests::a_full_volume_at_the_intent_is_a_refusal_…` |
| M6 | `intent_log::record_refusal` deixa de ser escrita crítica (sem reserva) | só o teste físico no Linux `intent_log::tests::the_refusal_of_a_change_survives_a_physically_full_volume` (a escrita falha com o volume cheio) |
| M7 (revisão) | `write_gate::decide`: o passo 8 (disco) antes do passo 7 (tempo) | `write_gate::a_paused_disk_is_judged_after_the_time_and_never_hides_it` |
| M8 (revisão) | `refuse_in_task`: a guarda não reavalia o volume depois do `storage_full` | `jobs_e2e::a_volume_that_fills_after_the_gate_refuses_the_change_inside_the_task_…` (a guarda continua `Normal`) |

Sobrevivente declarado: a **escolha do ponto de chamada** (`refuse_in_task` usa `record_refusal_with_reserve`, o gate usa `record_refusal`): trocar uma pela outra não derruba teste algum, porque a diferença só aparece com ENOSPC físico e o teste físico (Linux) exerce as duas funções diretamente, não o ponto de chamada; um e2e físico de `change.apply` não foi feito. Fora isso, nenhum. Não houve mutação do mapeamento `From<sqlx::Error>` → `IntentError::StorageFull` isolado: o teste portátil `a_full_database_is_storage_full_…` o exige (código `13`), então o sobrevivente seria redundância com ele.

### Verificação (14/11/2026)

- `python -X utf8 tools/verificar.py run --afetados` (Windows, perfil `dev`, slot `e3b`): `VERDE COM RESSALVAS | passou 976, falhou 0, ignorado 1 | puladas 21 em 6 suíte(s) | impedidas 0` (fmt e clippy `-D warnings` ok; `server/lib` 329, `server/compartilhado(8)` 67, `contracts/lib` 102, `contracts/compartilhado(2)` 20, `agent/lib` 284, `agent/compartilhado(17)` 174). As puladas são as de sempre (simulador de laboratório e volume pequeno ausentes no Windows, zona de horário), não as desta tarefa.
- `python -X utf8 tools/verificar.py run --suites agent/jobs_e2e,agent/change_e2e,agent/write_gate,server/discovery_agent,server/port_checks`: `VERDE COM RESSALVAS | passou 93, falhou 0, ignorado 0 | puladas 5` (SERVER real e PostgreSQL descartável do `verificar`, loopback; as 5 puladas: simulador de laboratório e volume pequeno, as mesmas).
- Revisão do Sênior (mesma data): `verificar run --suites agent/jobs_e2e,agent/change_e2e,agent/write_gate,agent/lib,server/discovery_agent,server/port_checks`: `VERDE COM RESSALVAS | passou 379, falhou 0, ignorado 0 | puladas 7` (fmt e clippy `-D warnings` ok; o e2e novo de `jobs_e2e` repetido 3 vezes sem falhar); `python -X utf8 tools/check_docs.py`: `10 arquivo(s); 0 violação(ões)`.
- Linux (Podman, tmpfs de 16 MiB, `--network none`, volume de build próprio `tarantula_full2_target`, removido ao fim): `--lib -- the_refusal_of_a_change` passa 1 teste de 1 (com a mutação M6, falha).
- Não executado: Windows com volume pequeno real (VHD), Windows Server, e os testes `jobs_e2e` de ENOSPC físico da 03-T5b (não são desta tarefa).
