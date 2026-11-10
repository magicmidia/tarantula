> Parte do [CONTRATO-OND-04](../CONTRATO-OND-04.md) (índice, matriz de permissões, regras transversais e perguntas abertas). Um arquivo por tarefa: trilhas paralelas editam arquivos diferentes. **Rascunho (04-T1), corrigido após a revisão do Sênior. Revisão do Sênior recomendada (rotina alheia substituída).**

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
