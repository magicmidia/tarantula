> Parte do [CONTRATO-OND-04](../CONTRATO-OND-04.md) (índice, matriz de permissões, regras transversais e perguntas abertas). Um arquivo por tarefa: trilhas paralelas editam arquivos diferentes. **Rascunho (04-T1), corrigido após a revisão do Sênior. Implementado em 04-T12 (Pleno): ver [Implementação, provado, não provado e dívidas](#implementação-provado-não-provado-e-dívidas-04-t12-pleno); o texto acima segue sendo o contrato e o que a implementação decidiu diferente está lá. Revisão do Sênior obrigatória (rotinas alheias substituídas) e ainda não feita.**

## Agendas completas e janelas de mudança (04-T12)

Fontes: DEC-129 (P-40, P-41), roadmap 3.4, [03-T14](../ond03/03-T14-agendas.md) (motor `contracts::schedule`, `schedules`, `schedule_revisions`, `schedule_executions`, `run`, `pause`, `resume`, histórico, teto de autorização), 03-T16 (purga), [04-T3](04-T3-avaliacao.md), [04-T8](04-T8-alertas.md). Código: `Tarantula-SERVER/src/schedules.rs` e `schedules_api.rs` (alheios à OND-04: **um escritor**, o dono da trilha C-agendas), novo `change_windows.rs`, `schedules_server.rs`, migração `0300_schedules_complete.sql`, `tests/change_windows.rs`, `tests/schedules_server.rs`.

### O que a 03-T14 já entrega (não refazer)

Criar/ler/substituir (nova revisão)/remover (lápide) agenda `config`/`facts`; `pause`, `resume`, `run` (executar agora, em nome do administrador), `GET …/executions`; teto de autorização por organização; ocorrência determinística; eleição do AGENT. **Esta tarefa acrescenta só:** (1) tipos executados **pelo SERVER**, (2) cancelar execução em curso, (3) janelas de mudança. Escrita continua **não agendável**.

### Tipos novos

| `kind` | Quem executa | Alvo | Notas |
|---|---|---|---|
| `policy_evaluation` | SERVER (varredor/agendador) | uma política ou todas as ativas da organização | usa o mesmo motor de cron/intervalo/fuso; a política publica `frequency_seconds` (T2) e isso **cria/mantém** a agenda dela (revisão automática, `authorized_by` = quem publicou); também criável à mão por `schedule.manage`. Executar é reavaliar dados **já existentes**: não toca equipamento, não exige grant |
| `retention_purge` | SERVER | organização | **interno**: criado por 03-T16, listado somente leitura (`internal: true`, sem criar/editar/remover pela API); aparece no histórico. **Esta tarefa (bloco 0300) acrescenta a ele a purga do histórico de status (P-46, 90 d)**, abaixo |
| `secret_rotation` | SERVER | organização | **só rotação interna** do SERVER (Pergunta 14, recomendação); **não** escreve em equipamento; se o mecanismo não existir em 03-T9/T10, o tipo sai da OND-04 (não inventar) |

`schedule_revisions_guard` (0180) exige "modelo publicado" e ativos do AGENT: para os tipos do SERVER a revisão não tem modelo nem ativos (`CHECK` por tipo). A rotina é **substituída** em `0300` por `CREATE OR REPLACE` **depois de conferir quem a chama e se outra migração a substituiu** (LIÇÕES 12; a 0171 já renomeou rotinas relacionadas); teste de `migrate` duas vezes e fora de ordem. O pacote de operação **não** leva agendas do SERVER (`collection_schedule_entries` filtra por `kind`; mutação: um tipo do SERVER vazando para o pacote).

### Execução de tipos do SERVER

Tabela `schedule_server_runs` (id determinístico `occurrence_id` do motor, organização, agenda, revisão, `slot`, `absorbed`, `state`, contagens `planned/done/failed`, `started_at/finished_at`, `cancel_requested`): `pending → running → completed | failed | cancelled`. Final: os três últimos. **Coalescência** igual à 03-T14 (várias ocorrências vencidas = uma, no último slot, `absorbed`). Uma execução por vez por agenda (índice único parcial; a nova ocorrência enquanto há uma `running` é absorvida). Autorização vencida (teto do 03-T14) ⇒ a revisão não roda, falha **visível** (`authorization_expired`), nunca renova sozinha. Item a item: ativo com erro conta em `failed` e o lote segue (LIÇÕES 8).

### Purga do histórico de status (P-46, 90 dias; dono: esta tarefa)

A tabela do histórico é `agent_asset_status_events` (`0020_agent_status_events.sql:7`). O passo de purga, dentro de `retention_purge`, apaga **somente** linhas de `agent_asset_status_events` com `committed_at` (instante central durável) mais antigo que 90 dias (provisório, configurável), **item a item** em lotes limitados, uma falha não interrompe o resto (LIÇÕES 8), contado em `schedule_server_runs`. **Mantém `agent_event_receipts`** (antirreplay: `agent_asset_status_events` referencia o recibo com `ON DELETE RESTRICT`, `0020:16-18`, e o recibo continua valendo; reenviar um evento antigo continua recusado). **Não toca** `assets.observed_status`/`observed_status_at`: a guarda `observed_status_at <= receipt.committed_at` (`0020:83`) continua impedindo que um evento mais antigo faça o status regredir, e a purga não pode alterar essa linha. Provas: evento de 91 d purgado e de 89 d não (relógio injetado); o `observed_status` do ativo não muda; reenvio do evento purgado é recusado pelo recibo; ativo com um só evento antigo mantém o status atual. **Mutações:** purga por `observed` do AGENT em vez de `committed_at`; purga que apaga `agent_event_receipts`.

### Cancelar execução

`POST schedules/{s}/executions/{e}/cancel` (`schedule.manage`): 
- tipos do SERVER: marca `cancel_requested`; o lote para **entre** lotes de 200 ativos; `cancelled` com contagens parciais preservadas (resultados já gravados permanecem válidos).
- tipos do AGENT (`config`/`facts`): cancela os **jobs** da execução por `jobs::cancel` (imediato para `accepted`/despacho sem lease; **solicitado** para os em andamento, que o AGENT confirma; job `running` não é morto à força). Execução com todos os jobs terminais ⇒ `409 execution_finished`. Nada disso apaga artefato/versão já recebida.

Estados da execução (visão da API): `pending`, `running`, `completed`, `failed`, `cancel_requested`, `cancelled`; proibido sair de terminal e cancelar duas vezes com efeito diferente (idempotente).

### Janelas de mudança (P-41: só sinalizam)

Uma janela é **informação**: nunca impede coleta, mudança ou correção; só alimenta (a) o alerta `change_outside_window` (T8) e (b) o aviso "fora da janela" na prévia de mudança (T5) e no detalhe da mudança.

Janela = `{name, scope {all\|tags_any\|sites\|assets}, cron (5 campos), duration_minutes (1 a 10 080), zone (IANA), valid_from?, valid_until?, enabled}`; revisões **imutáveis** (como `schedule_revisions`: revisão = próxima, lápide final), reaproveitando `contracts::schedule` (cron, fuso e DST com as mesmas regras: sobreposição = primeira ocorrência, lacuna = instante do offset anterior). "Dentro da janela" no instante `t` = existe slot `s` com `s ≤ t < s + duration` (varredura de slots em `[t − duration, t]` com `next_after`; sem implementar relógio próprio). Escopo de um ativo = união das janelas habilitadas que o cobrem; **ativo sem nenhuma janela aplicável não gera "fora da janela"** (o conceito está inativo para ele).

Avaliação: ao registrar uma versão de configuração (`config.version_created`, consumidor idempotente, `observed_at` central, não o relógio do AGENT) com origem **externa** (a versão não é `changes.result_version_id` nem ocorre com mudança do ativo em `started`/`verifying`, T5) ⇒ se fora de todas as janelas do ativo, `alert_raise(change_outside_window)`; se a ordem de chegada contradiz o `observed_at` (`late`/`observed_skewed`), marca `time_unverified` no alerta (evidência fraca, DEC-036). "Autor" só se sabe para mudança feita pelo Tarântula; as demais são "externo" (roadmap, riscos de 3.3).

### Dados (migração 0300)

`schedule_server_runs`; colunas/`CHECK` de `schedules.kind` estendidas; `change_windows` + `change_window_revisions` (imutáveis) + `change_window_catalog` (visão `security_invoker`); função `change_window_covers(org, ativo, instante)`; RLS `FORCE`, `PTA20`, runtime sem `UPDATE`/`DELETE` em revisões e execuções; teto de 200 janelas por organização (provisório).

### API (sob `/api/v1/organizations/{o}/`)

| Rota | Capacidade | Efeito |
|---|---|---|
| (03-T14) `schedules…` | `schedule.read` / `schedule.manage` | com os tipos novos aceitos em `POST/PUT` (`kind`, `policy_id`) |
| `POST schedules/{s}/executions/{e}/cancel` | `schedule.manage` | cancela execução em curso |
| `GET|POST change-windows`, `GET|PUT|DELETE change-windows/{w}` | `schedule.read` / `schedule.manage` | `PUT` = nova revisão, `DELETE` = lápide; `If-Match`, `Idempotency-Key` |
| `GET change-windows/evaluate?asset=&at=` | `schedule.read` | diagnóstico: o instante cai em janela? (puro, sem efeito) |

### Matriz (T-04)

| Capacidade | Admin. global | Admin. org. | Operador | Leitor |
|---|---|---|---|---|
| `schedule.read` | A | A | A | A |
| `schedule.manage` (tipos novos, cancelar, janelas) | A* | A | — | — |

Operador não cria agenda nem janela (P-40, DEC-074); executar agora de qualquer agenda continua ato do administrador.

### Auditoria

`schedule.execution_cancelled`, `schedule.policy_evaluation_created|…` (as existentes de 03-T14 valem), `change_window.created|updated|removed|listed|read`; do sistema: `schedule.server_run_started|finished|cancelled`.

### Invariantes de segurança

1. Agenda do SERVER nunca vira job de equipamento nem entra no pacote do AGENT.
2. Nenhuma agenda escreve (`kind` fechado); a janela **nunca** bloqueia nada (teste: coleta e mudança em ativo fora da janela seguem; só o sinal muda).
3. Isolamento: política/janela/execução de outra organização `404`; execução do SERVER só vê a organização do contexto.
4. Cancelamento não apaga resultado e não mata job em execução à força.
5. `CREATE OR REPLACE` da 0300 não regride nenhuma garantia de 0180/0171 (testes de 03-T14 inteiros continuam verdes: `schedules`, `schedules_flow`, `migrations_checksums`).

### Provas exigidas

`tests/schedules_server.rs`: `policy_evaluation` roda no slot, coalesce (`absorbed`), cancelável entre lotes, autorização vencida falha visível, uma execução por vez, ativo ruim no meio, pacote sem agenda do SERVER; cancelamento de execução do AGENT (accepted imediato, running solicitado). `tests/change_windows.rs`: dentro/fora, DST (sobreposição, lacuna, Lord Howe), ativo sem janela não alerta, janela desabilitada, revisão imutável e lápide, "fora da janela" não impede a mudança, instante com `observed_skewed`; matriz. **Mutações:** purga de status apagando recibos ou tocando `assets.observed_status`; tipo do SERVER no pacote; janela bloqueando coleta/mudança; ativo sem janela alertando; `observed_at` trocado por chegada; cancelar `running` à força.

### Riscos

Dependência cruzada com 03-T14 (função alheia substituída; arquivo `schedules.rs` com dois donos no tempo: só serializar); "rotação de segredo" depende de existir mecanismo interno (Pergunta 14); janelas com `duration` longa em milhares de ativos: `change_window_covers` precisa de índice e teste de custo.

## Implementação, provado, não provado e dívidas (04-T12, Pleno)

Estado: implementado e provado contra o PostgreSQL descartável do `tools/verificar.py` (`TARANTULA_TEST_REQUIRE_DB=1`). **Revisão do Sênior obrigatória e ainda não feita** (a tarefa substitui rotinas das migrações 0180/0181/0182 e a guarda de revisão). O SERVER **não liga** `schedules_server::run_worker` em `main.rs` (integração do Gerente, junto com `evaluation::run_worker`): sem os dois ligados a execução do SERVER fica `running` esperando a avaliação. Sem WEB (04-T14). Sem AGENT: nenhuma migração do AGENT.

### O que entrou, por arquivo

| Arquivo | Conteúdo |
|---|---|
| `Tarantula-SERVER/migrations/0300_schedules_complete.sql` | tipo `policy_evaluation` (`schedules.kind`, coluna `policy_id` da revisão, `schedules.auto_policy_id`); guarda `schedule_revisions_guard` **substituída** com a forma por tipo; `schedule_target_assets`, `schedule_asset_in_target` e `collection_schedule_entries` **substituídas** com o filtro de tipo; `schedule_catalog` (colunas `policy_id`, `automatic`); `schedule_server_runs` + `schedule_server_run_items`; rotinas do sistema (`schedule_server_candidates`, `_organizations`, `_runs_open`, `_run_start`, `_retention_start`, `_run_step`) e da pessoa (`_run_cancel`, `_run_manual`); purga `agent_status_history_purge` + índice por idade; `change_windows`, `change_window_revisions`, `change_window_catalog`, `change_window_applicable`; gatilho `schedule_policy_sync` em `policy_state` |
| `src/schedules_server.rs` (novo) | `plan` (puro: slot devido, absorvidos, expiração), `start_due`, `step`, `tick`/`tick_in`, `run_worker`, `run_id`/`purge_id` |
| `src/change_windows.rs` (novo) | rotas das janelas, `coverage`/`is_inside`/`Coverage` (o veredito que a 04-T5 chama) |
| `src/schedules_api.rs` | `kind: policy_evaluation` em criar/substituir/pausar/retomar/executar agora; `POST …/executions/{e}/cancel`; `GET …/server-runs`; histórico de execuções do SERVER; `begin`/`finish`/helpers viraram `pub(crate)` |
| `lib.rs`, `http.rs`, `audit_read.rs` (4 chaves: `done`, `failed`, `planned`, `window_id`), `protocol/admin.openapi.yaml`, `tests/authorization_matrix.rs` (10 rotas novas), `tests/fixtures/migrations.sha256` | toques mínimos. Sem capacidade nova (`schedule.read`/`schedule.manage` já existem: `authorization.rs` e `roles.rs` não mudaram) |
| `tests/schedules_server.rs`, `tests/change_windows.rs` | suítes de banco |

### Decisões e desvios do contrato (o Gerente confirma)

1. **`retention_purge` não é uma linha de `schedules`.** O contrato diz "criado por 03-T16", mas a 03-T16 nunca criou agenda alguma (o agendador de retenção é interno). A purga do histórico de status é uma execução **interna** diária por organização (`schedule_server_runs.kind = 'retention_purge'`, sem `schedule_id`, id determinístico `occurrence_id(org, "-", "retention_purge", 0, início do dia UTC)`), listada **somente leitura** em `GET /server-runs` com `internal: true`. Não há criar/editar/remover nem cancelar pela API (o cancelamento é só de execução de agenda). Organização suspensa não a inicia (como a purga de 30 dias do T11, DEC-067).
2. **`secret_rotation` saiu da OND-04** (o contrato manda sair se não houver mecanismo interno em 03-T9/T10; não há rotação interna de segredo no SERVER). Nenhum tipo foi inventado.
3. **`change_window_covers(org, ativo, instante)` não existe em SQL.** Decidir "dentro da janela" exige o motor de cron/fuso/horário de verão, que é Rust (`contracts::schedule`, o mesmo do AGENT); reimplementá-lo em SQL seria um relógio próprio. O banco diz **quais janelas se aplicam** ao ativo (`change_window_applicable`: habilitadas, não removidas, escopo cobre o ativo) e o Rust (`change_windows::coverage`) julga o instante. `Coverage::applicable() == false` (nenhuma janela cobre o ativo) é "conceito inativo", nunca "fora".
4. **O alerta `change_outside_window` NÃO é levantado aqui.** O brief da trilha o atribui à 04-T5 (só ela sabe se a versão tem origem externa: `changes.result_version_id`, mudança em `started`/`verifying`) e a T5 não está na base. A T12 entrega o veredito (`coverage(tx, org, ativo, instante)` com o instante **central** da versão, nunca a chegada nem o relógio do AGENT; `GET change-windows/evaluate?asset=&at=` é o diagnóstico) e **não toca `alert_catalog()`**: quem levantar o alerta vira `c_source = true` em migração própria. `time_unverified` também é da T5.
5. **Execução de `policy_evaluation` espelha as corridas de avaliação da 04-T3.** A execução pede `evaluation_run_create(org, política, 'schedule')` por política (uma em sub-transação: a que não puder ser pedida conta em `failed` e as outras seguem) e acompanha `evaluation_runs` dos itens (`schedule_server_run_items`): `planned` = políticas pedidas, `done` = corridas `finished`, `failed` = pedido recusado ou corrida `failed`. Termina quando todas as corridas dos itens são finais: `cancelled` se houve pedido de cancelamento, `failed` se todas falharam, senão `completed`. Se já existe uma corrida aberta da mesma revisão (a da publicação), o item **a compartilha**: o cancelamento só para corridas de gatilho `schedule` (nunca a de outro gatilho).
6. **A agenda automática da política** (`frequency_seconds`, T2 "cria/mantém a agenda dela") é um gatilho `AFTER UPDATE` em `policy_state` **só quando há pessoa na transação** (a publicação): cria/renova a agenda `policy_evaluation` da política (`auto_policy_id`, `managed_by: policy`, intervalo, fase mantida, autorização = quem publicou, pelo teto da organização menos 60 s) e a remove (lápide) ao retirar a política. Qualquer erro do gatilho é engolido e **a publicação nunca falha por causa dele** (sem agenda, não fica meia agenda). A autorização vence no teto (padrão 90 dias): republicar renova; o administrador vê `authorization_expired` e uma execução `failed`.
7. **Cancelamento do AGENT**: a execução é o job (`schedule_executions.job_id`); `jobs::cancel` (aceito/sem lease: cancelado; em andamento: solicitado, o AGENT confirma; nunca à força). Job final ou já cancelado: `409 execution_finished`; repetir um pedido já feito: o mesmo `cancel_requested`.
8. **"Avaliar agora"** é `POST schedules/{s}/run` numa agenda do SERVER: ato do administrador **sem grant `collection.run`** e sem job; uma execução manual (`source: manual`, `slot` = o segundo do pedido), uma por vez (`409 execution_open`), nunca renova a autorização (`422 authorization_expired`), `409 organization_suspended` em organização suspensa (inclusive para o global). A execução automática de uma agenda de coleta pelo grant do outro administrador (03-T14) continua como estava.
9. **Escopo da passada**: `tick_in(pool, now, Some(org))` restringe a uma organização (um worker de uma organização só; as suítes, que dividem um banco). `tick` é todas.

### O que a execução do SERVER garante (e onde está a prova)

| Regra | Camadas | Prova |
|---|---|---|
| Agenda do SERVER nunca vira job de equipamento nem entra no pacote do AGENT (a revisão não nomeia ativo: um filtro ingênuo casaria **todos**) | `collection_schedule_entries`, `schedule_target_assets`, `schedule_asset_in_target` filtram por tipo; a API recusa modelo/fluxo/ativo; o `CHECK` da revisão e a guarda do tipo | `schedules_server::a_schedule_of_the_server_never_reaches_…`, `the_shape_a_kind_allows_…`, unitário `a_schedule_of_the_server_names_no_model_…` |
| Sem grant de coleta para `policy_evaluation`; operador e leitor nunca escrevem | API (`is_server_schedule`), matriz | `a_policy_evaluation_needs_no_collection_grant_…`; matriz (10 rotas × papéis × condições) |
| Slot pelo motor do AGENT, uma execução para o que venceu, o resto `absorbed`; uma por vez por agenda; reenvio da mesma ocorrência não cria outra | `plan` (puro), `schedule_server_run_start` (id determinístico, índices únicos por agenda aberta e por slot) | `what_came_due_…`, `one_run_is_open_at_a_time_…`, unitários de `plan` |
| Autorização vencida: execução `failed` `authorization_expired`, **uma por revisão**, nenhum slot ≥ fim da autorização roda, nada renova | `plan` (corta em `authorized_until − 1`), rotina (índice único parcial) | `an_authorization_that_ended_…` |
| Organização suspensa, autorizador suspenso/rebaixado/removido param ocorrências **futuras**; execução já aceita segue (DEC-071) | `schedule_server_authorizer_ok` em candidatos e na rotina de início, travas `FOR SHARE`; o passo não olha a organização | `a_suspended_organization_or_a_lost_authorizer_…` |
| Cancelar entre passos, mantendo contagens e o que foi feito, sem tocar corrida de outro gatilho; terminal é final; idempotente; mesmo cancelamento por outra agenda/organização `404` | `schedule_server_run_cancel`, guarda de `schedule_server_runs` | `a_cancellation_stops_between_assets_…`, `cancelling_is_idempotent_…`, `cancelling_an_execution_of_the_agent_…` |
| Purga do histórico de status > 90 d por `committed_at`, item a item, **sem** apagar recibo nem mexer em `assets.observed_status` | `agent_status_history_purge` (subtransação por evento, retomada por cursor); o status regride? não: guarda `observed_status_at` de 0020 | `the_status_history_older_than_ninety_days_…`, `the_purge_goes_on_item_by_item_…`, `a_purge_cancelled_between_batches_…` |
| Uma política que não pode ser pedida no meio das outras conta em `failed` (com código no item) e as demais seguem; a execução termina `completed` quando as outras fazem o trabalho | sub-transação por política em `schedule_server_run_step` | `a_policy_that_cannot_be_asked_for_counts_as_failed_and_the_others_go_on` |
| Rotinas do sistema recusam sessão de pessoa; cancelar/avaliar agora recusam o sistema | `schedule_server_system_only`, `current_user_id() IS NULL` | `the_purge_of_a_suspended_organization_…` |
| Janela só sinaliza: coleta/execução de ativo fora de toda janela segue; ativo sem janela não é "fora"; `at` do instante, não a chegada | nenhum ponto de bloqueio existe; `Coverage` | `a_collection_of_an_asset_outside_every_window_goes_on`, `an_asset_no_window_covers_is_never_outside`, `a_past_instant_is_judged_…` |
| Janela: dentro/fora, DST (sobreposição 1×, lacuna no offset anterior, Lord Howe), escopos, habilitada, validade, revisão imutável e lápide (dono também), teto de 200, isolamento | `change_window_applicable`, `is_inside`, gatilho das revisões | `tests/change_windows.rs` (16 testes) |

### Provas executadas

Executado em 11/11/2026 (`CARGO_TARGET_DIR=C:/tarantula-target-e3b`, banco descartável em loopback do `tools/verificar.py`, `TARANTULA_TEST_REQUIRE_DB=1`), saída literal da última linha de cada comando:

- `python -X utf8 tools/verificar.py run --suites schedules_server,change_windows,schedules,schedules_flow,authorization_matrix,audit_read,migrations_checksums,operation_package,authorization,roles,contract,rls` (as suítes da área e as da 03-T14 que a tarefa toca): `RESUMO: VERDE | passou 147, falhou 0, ignorado 0 | puladas 0 em 0 suíte(s) | impedidas 0 | 76s`.
- `python -X utf8 tools/verificar.py run --afetados` (fmt, clippy `-D warnings`, `server/lib`, 73 suítes compartilhadas do SERVER, as dedicadas, `agent`), **primeira execução**: `RESUMO: FALHOU | passou 1279, falhou 2, ignorado 1 | puladas 1 em 1 suíte(s) | impedidas 0 | 885s`. As duas falhas: (a) `evaluation_guards::the_owner_cannot_rewrite_the_history_a_final_run_or_a_result_with_the_same_fingerprint` (`TRUNCATE tarantula.evaluation_runs`): **regressão minha**, a chave estrangeira de `schedule_server_run_items.evaluation_run_id` para `evaluation_runs` trocava a recusa do gatilho de `TRUNCATE` (0210) por outro erro; a chave foi retirada na própria `0300` (antes de integrada); (b) `audit_read::tests::detail_keys_are_sorted_and_unique` (`audit_read.rs:634`, `"since_unix_seconds" must come before "simulation_id"`): **preexistente no HEAD** (`git show HEAD:Tarantula-SERVER/src/audit_read.rs`: `since_unix_seconds` na linha 189 e `simulation_id` na 191), não é desta tarefa e **não foi corrigida** (arquivo compartilhado; as quatro chaves da T12 estão em ordem).
- Mesmo comando, **segunda execução** (depois da retirada da chave): `RESUMO: FALHOU | passou 1279, falhou 2, ignorado 1 | puladas 2 em 2 suíte(s) | impedidas 0 | 738s`. Falhas: `audit_read::tests::detail_keys_are_sorted_and_unique` (a mesma, preexistente) e `retention::a_deleted_asset_with_many_records_is_cleaned_in_bounded_steps` (`retention.rs:2688`), **sensível à carga** (a seção da 04-T3 já registra que falha numa execução com muitas suítes e passa isolada): `--suites retention` sozinha: `RESUMO: VERDE | passou 47, falhou 0, ignorado 0 | puladas 0 em 0 suíte(s) | impedidas 0 | 24s`. Puladas: `server/lib` ×1 (`TARANTULA_TEST_SMALL_VOLUME is not set`) e `agent/schedule_e2e` ×1 (`no zone changes its clock in the next 40 days`). `evaluation_guards` passou nesta execução.
- Depois da retirada da chave: `python -X utf8 tools/verificar.py run --suites evaluation_guards,schedules_server,change_windows,migrations_checksums,schedules,schedules_flow,authorization_matrix`: `RESUMO: VERDE | passou 97, falhou 0, ignorado 0 | puladas 0 em 0 suíte(s) | impedidas 0 | 87s`. Com o teste acrescentado depois (a política que não pode ser pedida no meio de várias), `--suites schedules_server,change_windows`: `RESUMO: VERDE | passou 34, falhou 0, ignorado 0 | puladas 0 em 0 suíte(s) | impedidas 0 | 17s`.
- `python -X utf8 Tarantula-SERVER/tools/openapi_lint.py`: `124 caminhos, 177 operações, 20 regras` e `Resumo: 0 violação(ões): ALTA=0 MÉDIA=0 BAIXA=0` (10 rotas e 8 esquemas novos; `ScheduleInput` deixou de exigir `model_sha256`, que só os tipos de coleta exigem).
- Contagem dos testes novos: `tests/schedules_server.rs` 18, `tests/change_windows.rs` 16, unitários 4 (`schedules_server`), 3 (`change_windows`) e 1 (`schedules_api`); a matriz de autorização ganhou 10 linhas (`authorization_matrix.rs`, `ENDPOINTS`).
- Os testes de uma suíte dividem **um** banco; por isso `tick_in` (uma organização) e fixtures por organização (um gatilho de teste que recusa revisão é escopado à organização do teste e removido ao fim). A primeira execução falhou por isso (a passada global de um teste iniciava execuções de agendas de outro) e foi corrigida no teste, não no código de produção.
- Tempo do veredito com 200 janelas aplicáveis a um ativo: o teste afirma < 10 s (limite grosseiro); o valor medido **não foi registrado** (não é capacidade, DEC-015).


### Mutações (8; uma proteção por vez, suíte rodada, restauração conferida por hash)

Feitas em 11/11/2026 por `tools/verificar.py run --suites schedules_server` ou `change_windows` (as de SQL editando `0300_schedules_complete.sql` e reconstruindo o banco-modelo; as de Rust editando o arquivo): o defeito entra, a suíte roda, o arquivo é restaurado e **conferido por SHA-256** (igual antes e depois, nas oito). Cada uma falhou pelo teste que a prova deve ter:

| # | Mutação | Resultado |
|---|---|---|
| M1 | `collection_schedule_entries` sem o filtro de tipo (agenda do SERVER entra no pacote do AGENT) | **morta**: `a_schedule_of_the_server_never_reaches_the_package_…` (a entrada sem modelo chegou ao pacote: `snapshot: Decode(invalid type: null, expected a string)`) |
| M2 | `schedule_server_run_start` sem o ramo da autorização vencida (o slot depois do fim roda) | **morta**: `an_authorization_that_ended_is_a_failed_run_recorded_once_…` (sem a execução `failed` `authorization_expired`, uma execução `running` nasceu no lugar) |
| M3 | `schedule_server_authorizer_ok` sempre verdadeiro (organização suspensa e autorizador perdido ainda rodam) | **morta**: `a_suspended_organization_or_a_lost_authorizer_stops_what_is_next_…` ("no occurrence in a suspended organization") |
| M4 | `schedule_server_run_cancel` sem o filtro `trigger = 'schedule'` (cancela também a corrida de outro gatilho) | **morta**: `a_cancellation_stops_between_assets_keeps_what_was_done_and_spares_a_shared_run` |
| M5 | a purga apaga também `agent_event_receipts` | **morta**: `the_status_history_older_than_ninety_days_…` ("the receipt of a purged event is kept") |
| M6 | a purga mexe em `assets.observed_status` (primeira tentativa, `NULL`, violava a restrição da coluna: o erro era engolido item a item e a suíte falhou por outro motivo; refeita com um valor válido) | **morta** na refeita: `the_status_history_older_than_ninety_days_…` (o status mostrado não é mais `degraded`) |
| M7 | `GET change-windows/evaluate` ignora `at` e usa o instante da pergunta | **morta** (6 testes de `change_windows`: limites, horário de verão, escopo, instante passado) |
| M8 | janela que bloqueia: executar agora de ativo fora de toda janela vira `409` | **morta**: `a_collection_of_an_asset_outside_every_window_goes_on` |

Sobreviventes: nenhum nas oito. **Sem mutação própria** (limite de 8; cobertos por teste com controle positivo): o filtro de tipo de `schedule_target_assets` e `schedule_asset_in_target` (a M1 mutou só a terceira rotina; as duas outras têm a afirmação "0 linhas / falso" e o controle "a agenda de coleta resolve o ativo"), a coalescência (`absorbed`) e o corte por `ends_at`, o índice único de uma execução aberta por agenda e a guarda de `schedule_server_runs` (cada um com teste de SQL pelo dono), o limite de 200 janelas, a pausa da execução sem pessoa e o gatilho `schedule_policy_sync`, "ativo sem janela vira alerta" (`Coverage::outside_all`, teste unitário e de rota) e cancelar o job do AGENT à força (o `jobs::cancel` é alheio e não foi tocado).


### Não provado, impedido e dívidas

- **Não executado**: `migrate` duas vezes e fora de ordem sobre um banco que já tinha a 0310/0311 sem a 0300 (só o banco-modelo do `verificar.py`, que aplica todas em ordem, e `migrations_checksums`); `main.rs` com `schedules_server::run_worker` ligado (integração do Gerente); avaliação real (04-T3) consumindo as corridas pedidas (os testes terminam as corridas por SQL do dono); NATS; AGENT; WEB; Linux; carga (milhares de agendas e janelas: o teste do teto de 200 janelas com um ativo **não** mede capacidade); `GET change-windows/evaluate` com fuso removido do banco (o código de erro existe, sem teste).
- **Reenvio de um evento de status purgado** (o contrato dizia "continua recusado pelo recibo"): o recibo continua e responde com o **mesmo** recibo ao mesmo conteúdo (idempotente) e recusa conteúdo diferente (`PTA02`); `apply_agent_asset_status` **regrava** o evento antigo e a purga seguinte o remove; o status do ativo nunca regride (guarda `observed_status_at`). O contrato descrevia isto de forma mais forte do que o código faz.
- **A agenda automática renova só ao republicar**: depois do teto de autorização (90 dias por padrão) a reavaliação periódica para (visível como `authorization_expired` e execução `failed`) até o administrador renovar ou republicar. A avaliação por ingestão e na publicação não depende dela.
- **Corrida compartilhada**: uma execução cujo item compartilha a corrida de publicação só termina quando essa corrida termina; cancelar a execução não a para (de propósito).
- **Candidatos a cada passada**: `schedule_server_candidates` lista até 1 000 agendas por passada (não paginado; sem medição); fusos de agendas `cron` pedem as regras do fuso a cada passada em que há candidato.
- **`policy_not_evaluable`**: uma agenda de **uma** política retirada/nunca publicada vira execução `failed` visível por ocorrência (não pausa a agenda sozinha).
- **Conflito de nomes de rota**: `change-windows/evaluate` é rota estática antes de `{window_id}` (um id `evaluate` não existe: ids são UUID).
- **Janela com zona removida do banco** faz o veredito falhar (`422 window_zone_unavailable`); nada é adivinhado.
- A tolerância de 300 s e o jitter da 03-T14 não se aplicam (o SERVER lê o relógio central).
- O teto do corpo do pacote (5 MiB) **não foi tocado** e continua igual no Rust e nas rotinas SQL (`store_operation_package`, 0181); a suíte `operation_package` cobre 4,0–5 MiB gravado e 5 MiB + 1 byte recusado.
