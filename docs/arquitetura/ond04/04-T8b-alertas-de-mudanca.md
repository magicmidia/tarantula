> Parte do [CONTRATO-OND-04](../CONTRATO-OND-04.md). Fecha a dívida 5 de [04-T5](04-T5-mudancas.md) ("falta o consumidor chamar `alert_raise`/`alert_clear`") para os dois tipos de mudança e o achado 1 de [ond04-verificacao](../../desenvolvimento/ond04-verificacao.md). **Implementado; revisão do Sênior pendente (isolamento, idempotência).**

## Alertas de mudança (04-T8b)

Fontes: [04-T8](04-T8-alertas.md) (catálogo, deduplicação, estados), [04-T5](04-T5-mudancas.md) (estados e eventos), DEC-025/071/074. Código: `Tarantula-SERVER/src/alerts.rs` (`change_alerts`, no `AlertConsumer` que já existia), `src/changes.rs` (`announce` passa a gravar `change_id`), migração `0550_change_alerts.sql` (só o catálogo), `tests/alerts_changes.rs`.

### O que entrou

| Tipo | Quando abre | Severidade | Quando fecha |
|---|---|---|---|
| `change_failed` ★ | a mudança está `failed` | `critical` se `partial_effect`, senão `medium` (04-T8) | **só por pessoa** (`manual`, como o catálogo já dizia); o sistema nunca fecha |
| `change_uncertain` ★ | a mudança está `uncertain` | `critical` | sozinho (`auto`) quando a mudança sai de `uncertain`: decisão (`resolve`, `completed` ou `failed`), relatório tardio do mesmo AGENT (`verifying` ou `failed`) |

Uma decisão `failed` (ou um relatório tardio `rejected`/`partial`/`refused`) fecha a dúvida **e** abre `change_failed`: o alerta de falha é o que a pessoa ainda precisa olhar.

### Desenho (e por que sem migração de lógica)

1. **Fonte = os eventos que a mudança já anuncia** (`change.failed`, `change.uncertain`, `change.verifying`, `change.completed`), gravados no outbox **na mesma transação** da transição (`changes::record_transition`/`resolve`). Logo "aberto na transição durável" vale sem nada novo no banco: a transição e o evento confirmam juntos; o alerta nasce depois, em transação própria do consumidor (T8: uma falha do alerta nunca desfaz a mudança; o inbox entrega de novo).
2. **O evento diz qual mudança olhar.** O consumidor lê o **estado corrente** da mudança (`state`, `state_code`, `partial_effect`, com `FOR SHARE`: o estado lido não se move sob o levantamento; o runtime já trava `changes` assim em `changes.rs`) e faz o alerta dizer a verdade de agora: `uncertain` levanta `change_uncertain`; qualquer estado diferente de `uncertain` fecha a dúvida; `failed` levanta `change_failed` **somente quando o evento é `change.failed`** (revisão do Sênior, achado 1): uma pessoa pode ter resolvido o alerta de falha, e `change.uncertain`/`change.verifying`/`change.completed` da mesma mudança, entregues tarde ou de novo, só leem e fecham a dúvida, nunca reabrem a falha. Evento velho fora de ordem não reabre nada.
3. **Idempotência** vem da impressão digital do T8 (organização, tipo, sujeito `change:<id>`, discriminador vazio): reentrega da mesma mensagem é `Duplicate` no inbox; outra mensagem para o mesmo estado só soma `occurrences` no alerta aberto (um alerta, uma entrada `opened` na trilha, uma notificação `alert.opened`).
3a. **`change_id` no payload** (`changes::announce`): gravado em todo evento cujo agregado é uma mudança; **não** em `change.cycle_blocked`/`change.cycle_released`, cujo agregado é um bloqueio de ciclo (achado 3). Teste: `changes_guard` confere que esses dois payloads não têm `change_id`.
4. **Isolamento**: a organização é a **da mensagem** (subject do broker), nunca do payload. A leitura da mudança filtra por ela e roda sob RLS com o contexto dessa organização; as rotinas `alert_raise`/`alert_clear` ainda exigem `PTA20` (contexto = organização pedida) e recusam sessão de pessoa. Um evento da organização A que cite a mudança da B não acha a linha e não levanta nada em nenhuma das duas.
5. **Texto sem segredo**: `detail = {"code": <state_code>, "partial_effect": <bool>}`. `state_code` é vocabulário fechado (`CHECK` `^[a-z][a-z0-9_]{0,47}$` na tabela `changes`); nunca saída do equipamento, comando, configuração nem nota de decisão (a nota fica na mudança).
6. **Retenção e notificação**: as mesmas do T8, porque o alerta nasce pelas mesmas rotinas (`alert_log` emite `alert.opened`/`alert.resolved` para T9/T10; `alerts_purge` apaga o resolvido 365 d depois). Nada específico.
7. **Migração 0550** só redefine `alert_catalog()` com o corpo da 0260 (única definição; conferido que nenhuma migração posterior a substituiu) e vira `c_source = true` em `change_failed` e `change_uncertain`: sem isso `alert-settings` continuaria mostrando os dois como indisponíveis (`awaiting_04_t5`). **Não** é gatilho nem coluna nova. O que `0512` já fez (o `restore_settle_change_jobs` da 0511 foi removido; toda transição passa por `changes::transition`) é o que garante que nenhuma transição para `failed`/`uncertain` escapa sem evento; se alguém voltar a mexer em `changes.state` por SQL, precisa anunciar (ver dívida 2).
8. **OpenAPI, CLI, TUI e WEB não mudam**: o tipo do alerta é `string` no OpenAPI (sem enumeração); a WEB já tinha os rótulos (`resources/js/lib/alerts.ts`: "Mudança falhou", "Mudança com resultado incerto"). `openapi_lint.py` e `check_parity.py --estrito` continuam com 0 violação.

### Provado (executado)

`tests/alerts_changes.rs` (banco descartável do `tools/verificar.py`, `TARANTULA_TEST_REQUIRE_DB=1`; fluxo **real**: API, despacho do AGENT, relatório assinado, outbox, consumidor):

- `a_failed_change_opens_one_alert_by_effect_and_nothing_else_does`: mudança `applied` não alerta (controle); `rejected` abre `medium` e `partial` abre `critical`; `detail` exato (código e número); reentrega e segunda mensagem não duplicam (1 `opened` na trilha, 2 `alert.opened` no outbox); `change_failed` não tem resolução automática.
- `an_uncertain_change_alerts_and_the_alert_closes_when_the_doubt_ends`: dois alertas `critical`; reentrega não fecha; decisão `completed` fecha só o da mudança decidida (`resolution=auto`) e o outro continua; decisão `failed` fecha a dúvida e abre a falha.
- `the_late_report_that_ends_the_doubt_closes_the_alert_and_a_failure_opens_its_own`: relatório tardio `rejected` (falha aberta, dúvida fechada) e `applied` (`verifying`: dúvida fechada, **nenhuma** falha).
- `an_old_event_delivered_late_never_reopens_what_is_over`: `change.completed` entregue antes de `change.uncertain` deixa tudo fechado.
- `a_signal_of_one_organization_never_reaches_the_change_of_another`: evento de A com o id da mudança de B não levanta nada em A, B mantém o seu (controle), payload sem `change_id` é recusado (`invalid_payload`).
- `a_failure_a_person_resolved_is_not_reopened_by_the_other_events_of_the_change`: alerta `change_failed` resolvido por pessoa; `change.uncertain`/`verifying`/`completed` da mesma mudança não o reabrem; o evento `change.failed` (controle) levanta.
- `tests/migration_change_alerts.rs` (banco de upgrade, zera o schema): com 0001..0561 aplicadas **menos a 0550**, o doctor vê 1 pendente (`upgrade_pending`), `MIGRATOR.run` (o mesmo `run` do binário) aplica a 0550 fora de ordem sem erro, nenhuma migração fica suja, o checksum de **todas** as anteriores não muda, o veredito vira `up_to_date` e só as duas linhas do catálogo mudam.
- `tests/alerts.rs` (catálogo): os dois tipos deixaram de ser "sem fonte".

### Mutações (8, em `alerts.rs`, suíte `alerts_changes`, 2026-11-14; arquivo restaurado, hash conferido)

Mortas (7): M1 severidade ignora `partial_effect` (critical vira medium); M2 estados fora de `failed`/`uncertain` não fecham a dúvida; M3 `failed` não fecha a dúvida; M4 evento `change.verifying` ignorado (relatório tardio `applied`); M5 evento `change.completed` ignorado (decisão `completed`); M6 discriminador variável (quebra a deduplicação: dois alertas); M8 `change_uncertain` deixa de ser `critical`.

Revisão do Sênior (3 mutações a mais, mortas): `change_failed` levantado por qualquer evento (teste novo da falha resolvida); `change_id` gravado também nos eventos de ciclo (`changes_guard`).

Sobrevivente (1): **M7**, tirar `organization_id` do `WHERE` da leitura da mudança. É redundância deliberada: o contexto RLS da transação do consumidor já é a organização da mensagem (a leitura sob RLS não acha a mudança alheia) e `alert_raise` ainda recusa organização diferente do contexto (`PTA20`). Não há como exercitar o predicado sozinho sem rodar o consumidor com privilégio global, que ele não tem.

### Não provado / dívidas

1. **Organização suspensa (dívida declarada, DEC-067; o Sênior a aceitou como dívida)**: o T8 não abre alerta **novo** em organização suspensa (`alert_raise` devolve `suspended`) e o consumidor consome o evento uma vez; uma mudança aceita antes da suspensão que falha depois **não** gera alerta (a degradação continua visível na API da mudança). Mesma regra de todos os tipos; não há varredor de reconciliação para mudanças (reabrir um falho antigo a cada minuto contradiria a resolução manual).
2. **Sem rede de proteção do varredor**: se um dia uma transição para `failed`/`uncertain` deixar de anunciar o evento, nenhum alerta nasce. Hoje todas as transições anunciam (`record_transition`, `resolve`); a 0512 retirou o único SQL que não anunciava.
3. `occurrences` conta levantamentos explícitos: um segundo evento para o mesmo estado (não ocorre no fluxo atual) soma 1 sem abrir outro alerta.
4. `remediation_cycle_exhausted` (liberação do bloqueio resolve o alerta) e `change_offline_unverified` (T7) **continuam sem fonte** (`awaiting_04_t5` / `awaiting_04_t7` no catálogo): fora desta tarefa.
5. O cenário 41 do aceite (`tools/e2e-lab/lab_ace.py`) e os textos de [04-T8](04-T8-alertas.md), [04-T5](04-T5-mudancas.md) (dívida 5) e [ond04-verificacao](../../desenvolvimento/ond04-verificacao.md) (achado 1) ainda dizem "awaiting_04_t5"/"só observa": o Gerente atualiza (arquivos fora desta trilha). Alerta de e-mail/sino de mudança falha não foi exercitado de ponta a ponta com receptor real (mesma dívida do T9).
6. Sem medição de carga; nada aqui é capacidade (DEC-015).
