> Parte do [CONTRATO-OND-04](../CONTRATO-OND-04.md) (índice, matriz de permissões, regras transversais e perguntas abertas). Um arquivo por tarefa: trilhas paralelas editam arquivos diferentes. **Rascunho (04-T1), corrigido após a revisão do Sênior. Revisão do Sênior obrigatória.**

## Mudanças e correções no SERVER (04-T5)

Fontes: DEC-019/020/035/036/038/071/074/126 #4/129 (P-42, P-47), ARQUITETURA ("Restauração/correção usa ação publicada… Comparar estado esperado antes de aplicar… Travar operações conflitantes por ativo e limitar tentativas/ciclos"), 03-T2 (`jobs`, lease, fencing, `uncertain`), 03-T13 (`dispatch`), 03-T3 (`actions`, `Param::accepts`, `preconditions`, capacidade `config.restore`), 01R-T5 (grants `change.apply`). Código novo: `Tarantula-SERVER/src/changes.rs` (+ `changes_api.rs`), migração `0230_changes.sql`, `tests/changes.rs`. O executor no AGENT é [04-T6](04-T6-executor-agente.md); a assinatura/tetos, [04-T7](04-T7-autorizacoes-escrita.md).

### Princípios

- **Uma mudança = um ativo, uma lista ordenada de 1–20 passos** (`{action, params, rule_id?}`): "Corrigir tudo" de um ativo é **uma** mudança, uma prévia, uma confirmação, uma trava, um relatório (Pergunta 13).
- **O comando nasce do modelo**, renderizado por `Param::accepts` + `{{param}}` (o AGENT renderiza de novo do modelo assinado e compara o *digest*; discordância ⇒ recusa). A política só **referencia** ação.
- **Duas camadas de autorização** (índice, regra 1): grant `change.apply` de quem confirma, recalculado **até o aceite** (prévia, criação, confirmação, DEC-126 #4), **e** `WriteAuthorization` verificada no AGENT. **Depois do aceite (DEC-071) vale só a janela aceita**: `authorized_until = min(fim do grant na confirmação, valid_until da WriteAuthorization)` (automação: `valid_until` da autorização de automação); nem o estado da organização nem um grant revogado depois cancelam trabalho aceito (cancelar é ato de `change.manage`). Escrita offline bloqueada por padrão (DEC-020).
- Transporte de escrita: SSH e Telnet (sessão). Telnet exige **as duas chaves** (organização e ativo, DEC-038) na prévia, na confirmação e no AGENT. REST/SNMP não escrevem na v1 (Pergunta 7). Ação sem `error_patterns` no modelo não é gravável (`action_not_writable`; Pergunta 6).
- `restore` (DEC-019): o modelo v1 **não consegue expressar** enviar o corpo de uma versão (parâmetro ≤ 256 caracteres, comando ≤ 512; a versão sanitizada também não tem os segredos). O contrato prevê a mudança `restore` (alvo = `version_id`, comparação de estado-base, verificação pelo diff 03-T15), mas ela fica **desligada (`restore_unsupported`)** até a Pergunta 6 definir o passo de modelo que envia o conteúdo bruto da versão pelo canal de artefatos (ticket preso à mudança e ao *hash* na `WriteAuthorization`). Sem atomicidade prometida; sem rollback automático. A máquina de estados e o resto da tarefa não dependem disso.

### Estados

`requested → authorized → prepared → started → verifying → completed`; saídas `failed`, `uncertain`, `cancelled`. Terminais: `completed`, `failed`, `cancelled`. `uncertain` só sai por `resolve` (pessoa), por reconciliação por leitura ou por **relatório tardio** do mesmo AGENT/ficha (linhas abaixo; DEC-071).

| De → para | Quem/condição | Efeito | Proibido (gatilho `changes_guard` + `UPDATE` condicional) |
|---|---|---|---|
| ∅ → `requested` | `POST /changes` com prévia válida (usuário com grant) **ou** sistema (política com aprovação, T3→T5; **sem prévia**: a primeira prévia humana nasce em `POST changes/{id}/preview`) | linha + passos, trava do ativo, `change.requested` | outro `requested..uncertain` aberto no ativo (índice único parcial); ativo excluído; organização suspensa; 4.ª não manual no ciclo (abaixo) |
| `requested` → `authorized` | `confirm` (usuário com grant **recalculado**, TOTP se `change_settings.totp_required`, motivo ≥ 3 caracteres, `digest` igual ao recalculado) **ou** automático com autorização de automação vigente (T7) | `authorized_by`, `authorization_kind` (`user`\|`automation`), job criado (DEC-071: aqui é o **aceite**, com recibo/ID); `authorized_until` fixado | confirmar com prévia vencida (10 min, provisório) ou com `digest` divergente (`409 preview_stale`); confirmar sem grant; confirmador sem vínculo ativo |
| `authorized` → `prepared` | coleta de **snapshot** (03-T13 `accept_collection_job`; é uma coleta comum do ativo, sem `origin` próprio: a mudança guarda o `collection_id` em `snapshot_collection_id`) concluída e **estado-base igual** ao da prévia; pré-condições do modelo satisfeitas | `base_config_version_id` fixado; ticket da versão segurado contra a retenção (`hold_version`, 03-T16) | seguir com snapshot falho ou versão-base diferente da prévia ⇒ `failed(precondition_changed)` + reavaliação |
| `prepared` → `started` | despacho ao AGENT (`JobAssignment kind=change.apply`, ficha de *fencing*) e **`JobStart` aceito** (online, sem `offline_ok`) | `started_at`; a partir daqui nada cancela o efeito | despachar sem `WriteAuthorization`; redespachar um job **iniciado** ou **entregue** (seção "Job `change.apply`") |
| `prepared` → `verifying`\|`failed`\|`uncertain` | **só `offline_ok`**: o AGENT inicia sem `JobStart`, logo o SERVER nunca viu `started`; a transição nasce do **relatório** (`offline = true`: `applied` → `verifying`; `rejected`/`partial`/`refused` → `failed`; `uncertain` → `uncertain`) ou do fim da janela sem relatório (→ `uncertain(offline_no_report)`, ver abaixo) | `started_at` = evidência do AGENT (`observed_skewed`), nunca autoridade | fechar por lease, por `cancel_unanswered` ou por `authorization_expired` um job `offline_ok` entregue |
| `started` → `verifying` | relatório `applied` do AGENT | nova coleta + avaliação (verificação) | pular a verificação |
| `verifying` → `completed` | **com `rule_id`:** toda regra citada `compliant` **e** coleta de verificação concluída. **Passo sem `rule_id` (mudança manual):** a coleta de verificação concluída e registrada basta; o efeito esperado **não é avaliado** (não há regra) e o diff real aparece no detalhe rotulado `observed`. Em `restore`: versão-alvo igual à corrente normalizada | libera trava; contagem de ciclo | concluir sem verificação |
| `verifying` → `failed(verification_failed)` | regra ainda em `violation`/`insufficient_data` após a janela de verificação (3 min, provisório), **ou** (manual sem `rule_id`) coleta de verificação falha/estourada na janela: então `detail = applied_unverified` (o AGENT disse `applied`, o SERVER não conseguiu verificar) | alerta `change_failed`; **sem rollback** | repetir sozinho |
| `prepared` → `failed` | relatório `refused` (recusa **terminal** do gate de T7/T6, efeito nulo, **mesmo online**: o AGENT recusou antes de pedir o `JobStart`); `failed(delivery_expired)` da regra 3 abaixo | alerta `change_failed` (`medium`); `closed_code = refusal_code` | repetir; `refused` com `time_untrusted`/`storage_paused` (não existem: adiam, regra 5) |
| `started` → `failed` | relatório `rejected` ou `refused` (efeito nulo provado) ou `partial` (`partial_effect=true`) | alerta `change_failed` (`partial` = crítico) | repetir |
| `started` → `uncertain` | lease/sessão perdidos, `uncertain` do AGENT, queda após envio (T-08, DEC-071) | alerta `change_uncertain`; trava **mantida** | repetir sem decisão; qualquer saída exceto as de `uncertain` abaixo |
| `uncertain` → `verifying`\|`failed` | **relatório tardio** do **mesmo AGENT e da mesma ficha** (aceito: `dispatch.rs:26-28`; nada roda de novo): `applied` → `verifying`; `rejected`/`partial`/`refused` → `failed`; sempre auditado (`change.late_report`) | a verificação segue o fluxo normal | relatório tardio de outro AGENT/ficha/`attempt`; reabrir `completed`/`failed` |
| `uncertain` → `completed`\|`failed` | `resolve` (`change.manage`, TOTP) com `decision` e nota; ou **reconciliação por leitura** do AGENT que prova o estado esperado (→ `completed`, `reconciled=true`) | libera trava | `retry`; resolver sem decisão |
| `requested`/`authorized` → `cancelled` | solicitante (se ainda tem grant) ou `change.manage` | libera trava; nada foi entregue nem escrito | cancelar `started`/`verifying` (`409 change_in_progress`; cancelamento não desfaz efeito, ARQUITETURA); cancelar terminal |
| `prepared` + pedido de cancelamento | solicitante ou `change.manage`. Job ainda `accepted` (nunca entregue): `prepared → cancelled` imediato. Job **entregue** (`dispatched`): **não** vai a `cancelled`: grava `cancel_requested_at`, **revoga** a `WriteAuthorization` (T7) e aguarda prova (próxima linha) | libera trava só em `cancelled` | afirmar "nada foi escrito" para job `offline_ok` entregue |
| `prepared` (cancelamento pedido) → `cancelled` | prova de que nada foi feito: relatório `refused` (inclui `revoked`) ou, **sem** `offline_ok`, fim da lease sem `JobStart` (o AGENT não inicia sem o `JobStart` que o SERVER recusa) | libera trava; nada foi escrito | — |

Qualquer outra transição (pular estado, voltar, sair de terminal, `completed`→algo) é recusada **no banco**, com teste por SQL direto e pelo dono. Cada transição grava um passo imutável.

### Job `change.apply` e o despacho (extensão de `dispatch.rs`, dono T5)

`dispatch.rs:12-15` redespacha um job entregue e não iniciado quando a lease acaba, e `:931-947` (`cancel_unanswered`) fecha como `cancelled` um job entregue com cancelamento pedido. Isso é **falso para escrita** quando há `offline_ok`: o AGENT inicia sem `JobStart`, então "entregue e não iniciado" é indistinguível de "iniciado". Regras do `kind = "change.apply"` (excluído por `kind` nas rotinas de redespacho e de fechamento por lease):

1. **Nunca redespachado**, com ou sem `offline_ok` (uma `WriteAuthorization` é de uso único por `attempt`; nova tentativa é **nova** mudança).
2. **Com `offline_ok` e entregue (`dispatched`):** nunca fechado por fim de lease, por `cancel_unanswered` nem por `authorization_expired`. Cancelar vira `cancel_requested` + revogação da autorização. O job só fecha por **relatório** (inclusive tardio). Se `valid_until` da autorização passa e o relatório não chegou (margem: a lease), a mudança vai a `uncertain(offline_no_report)`: não se sabe se o AGENT executou; decidem pessoa, relatório tardio ou reconciliação por leitura.
3. **Sem `offline_ok` e entregue:** o AGENT só escreve com `JobStart` aceito; se a lease termina sem `JobStart`, o job fecha `cancelled(lease_expired)` e a mudança `prepared → failed(delivery_expired)` (nada escrito, provado pela regra do `JobStart`; alerta `change_failed` `medium`). Com cancelamento pedido, fecha como `cancelled`.
4. **Relatório tardio é aceito e auditado** (`dispatch.rs:26-28`): mesmo AGENT, ficha da execução que a mudança teve, mesma `change_id`/`attempt`; nada roda de novo.
5. **Adiamento do AGENT (`time_untrusted`, `storage_paused`, T6):** o AGENT não envia `JobFinish` nem relata recusa; para o SERVER o job continua entregue e valem as regras 2 e 3 acima (prazo/lease). Só a recusa **terminal** (`refused` + código) fecha o job `failed`.
6. **Janela do despacho/início:** só `authorized_until` (acima) vale; **não** se relê o estado da organização (`dispatch.rs:16-20`, DEC-071). Organização suspensa: o pacote vem **vazio**, então o `write_gate` (T7) usa o conteúdo da própria `WriteAuthorization` para ativo, modelo, transporte e chaves de host.

### Prévia

`POST /changes/preview` `{asset_id, steps | rule_refs, restore?: {version_id}}` devolve, sem efeito: modelo e `model_sha256`, **comandos renderizados** (sem segredo: parâmetros de ação não são secretos e passam pela varredura), pré-condições avaliadas (`met\|unmet`), **diff esperado** (`restore`: diff real entre a normalizada corrente e a alvo, 03-T15; correção: linhas esperadas da regra, rotulado `predicted`), impacto (transporte, tempo máximo do modelo, "fora da janela" se houver janela, T12), `base_config_version_id`, `expires_at` e `digest = SHA-256("tarantula/change-preview/v1" ‖ org ‖ ativo ‖ model_sha256 ‖ passos canônicos ‖ comandos ‖ base_version ‖ pré-condições)`. Pré-condição não satisfeita ⇒ `blocked: [códigos]`, sem `digest` (não confirmável). A prévia é salva (`change_previews`, 10 min) para o `digest` poder ser **recomputado** na confirmação com o estado de agora; qualquer divergência ⇒ `409 preview_stale`.

**Mudança que já existe (`POST changes/{id}/preview`).** A mudança `origin=approval` nasce **sem prévia** (criada pelo sistema) e qualquer mudança `requested` cuja prévia passou de 10 min não tem como obter `digest` novo por `POST changes/preview` (aquela rota recebe passos novos). Esta rota, só em `requested`, recomputa a prévia dos **passos congelados** (`change_steps_def`) com o estado de agora, grava um `change_previews` ligado à mudança e devolve o `digest` novo; o `confirm` só aceita o `digest` da prévia **mais recente** e ainda válida. Exige `change.apply` com grant cobrindo o ativo (a prévia não confirma nada); não altera passos, solicitante nem origem; `blocked` ⇒ sem `digest`. Prévia nunca devolve `base_sha256` nem hash da normalizada a quem não é administrador (índice, regra 12).

### Travas e ciclo

- **Trava por ativo:** uma mudança aberta (`requested`…`uncertain`) por ativo; coletas do ativo continuam, mas a de snapshot da mudança tem precedência; mudança `uncertain` bloqueia novas até `resolve`.
- **Ciclo (P-47/índice regra 4):** `change_cycles(org, ativo, política, regra)` conta, em 24 h **corridas**, as mudanças **não manuais** (`origin = automatic` **ou** `approval`) **ao nascerem**, qualquer que seja o fim: falharam, ficaram incertas, foram **canceladas** por pessoa e as bem-sucedidas (uma regra desfeita de fora e reaplicada em volta é o ciclo que se quer conter; contar só as automáticas deixaria o sistema recriar a solicitação `approval` cancelada a cada avaliação). Chave igual à do índice (ativo, política, regra). A 4.ª **não nasce**: grava `cycle_blocked`, abre alerta `remediation_cycle_exhausted` e **bloqueia a regra no ativo**. **Liberar** é ato próprio: `POST change-cycle-blocks/{id}/release` com `automation.manage` (Administrador da organização, DEC-074/P-40), motivo ≥ 3 caracteres, `If-Match`, `Idempotency-Key`, auditado (`change.cycle_released`); zera a contagem (`counted_from = agora`) e resolve o alerta. **Reconhecer ou silenciar o alerta não libera** (`alert.acknowledge` é do Operador; liberar por essa via violaria DEC-074/P-40). Mudança manual não conta e nunca é bloqueada pelo ciclo.
- **Concorrência:** criação e confirmação sob trava consultiva por ativo, relendo grant, estado da organização, versão-base e capacidade do modelo **sob a trava** (LIÇÕES 3: é o **aceite**). O **despacho e o início não releem** grant nem estado da organização: só a janela aceita (`authorized_until`, DEC-071; `dispatch.rs:16-20`); a validade julga o início contra essa janela.

### Dados (migração 0230)

`changes` (id, organização, ativo, `origin manual\|approval\|automatic`, `state`, `row_version`, solicitante, confirmador, `authorization_kind`, `reason`, `model_sha256`, `base_config_version_id`, `result_version_id` (a versão registrada pela coleta de verificação; é o que distingue mudança do Tarântula de mudança "externa", T12), `preview_digest`, `partial_effect`, `reconciled`, `attempt`, `closed_code`, timestamps `clock_timestamp()`), `change_steps_def` (passos congelados: ordem, `action`, `params` jsonb, `rule_id`, `policy_id`), `change_events` (trilha **imutável** de transições; sem `UPDATE`/`DELETE` nem para o dono), `change_previews` (ligada a `change_id` quando vem de `POST changes/{id}/preview`), `change_cycles` (+ `blocked_at`, `released_by/at`, `counted_from`), `reauth_throttles` (trava de força bruta do TOTP de confirmação, índice regra 13), `change_settings` (por organização: `totp_required` **padrão true**, quem mudou). `changes` também guarda `authorized_until`, `snapshot_collection_id`, `cancel_requested_at`, `closed_code`/`detail`. Hashes de conteúdo (`base_sha256`, `post_sha256`) ficam em coluna só de administrador e **nunca** em `change_events`, auditoria ou outbox (índice, regra 12); eventos de outbox ≤ 64 KiB com ids, códigos e instantes. RLS `FORCE`, FKs compostas, `PTA20`. Rotinas `SECURITY DEFINER` com `search_path` fixo: `change_request`, `change_confirm`, `change_transition`, `change_resolve`. O relatório do AGENT fecha a mudança na **mesma transação** que fecha o job (como `dispatch::finish`), só do AGENT da ficha, com a mesma `change_id`/`attempt`.

### API (sob `/api/v1/organizations/{o}/`)

| Rota | Capacidade | Efeito |
|---|---|---|
| `POST changes/preview` | `change.apply` (grant cobrindo o ativo) | prévia de passos novos |
| `POST changes/{id}/preview` | `change.apply` (grant cobrindo o ativo) | nova prévia dos passos congelados de mudança `requested` (inclui `origin=approval`); devolve `digest` novo |
| `POST changes` | `change.apply` | cria `requested` (`{preview_id, digest, reason}`, `Idempotency-Key`) |
| `GET changes`, `GET changes/{id}` | `change.read` | lista (cursor; `state`, `asset`, `origin`, `rule`) e detalhe com eventos; **comandos renderizados**, sem segredo; `base_sha256`/`post_sha256` **só** para Administrador (índice, regra 12) |
| `POST changes/{id}/confirm` | `change.apply` (o solicitante pode confirmar a própria mudança **manual**; Pergunta 12) | `{digest, totp_code?, allow_offline?, reason}` + `If-Match`; `Idempotency-Key`: a repetição devolve o mesmo resultado, não confirma duas vezes |
| `POST changes/{id}/cancel` | `change.apply` (solicitante) ou `change.manage` | `If-Match` |
| `POST changes/{id}/resolve` | `change.manage` | `{decision: completed\|failed, note}`, TOTP, `If-Match` |
| `GET change-cycle-blocks`, `POST change-cycle-blocks/{id}/release` | `change.read` / `automation.manage` | lista e liberação do bloqueio de ciclo (`{reason}`, `If-Match`, `Idempotency-Key`) |
| `GET|PUT change-settings` | `write_policy.manage` | `totp_required` (desligar exige TOTP e é auditado; padrão ligado) |

`401` → `404` → `403` → `400`. TOTP incorreto/reusado: `403 reauthentication_failed` (consome o passo por `tarantula.consume_totp_step`, `auth.rs:258`: passo já usado não vale de novo; `credentials.rs` só cifra/verifica, não tem contador). Falhas consecutivas por (usuário, organização) caem em `reauth_throttles` (índice, regra 13): bloqueado ⇒ `429 reauthentication_locked` com `Retry-After`, e o bloqueio vale também para `resolve` e `write-policy`. Organização suspensa: prévia/solicitar/confirmar `403`; `cancel` por `change.manage` continua (DEC-071/Pergunta 11).

### Matriz (T-04)

| Capacidade | Admin. global | Admin. org. | Operador | Leitor |
|---|---|---|---|---|
| `change.read` | A | A | A | A |
| `change.apply` (prévia, solicitar, confirmar) | G | G | G | — |
| `change.manage` (cancelar alheia, resolver) | A* | A | — | — |
| `write_policy.manage` (`change-settings`) | A* | A | — | — |
| `automation.manage` (liberar bloqueio de ciclo) | G | A | — | — |

Grant de operador escopado por tag/site/ativo **não** autoriza mudar a tag/site do ativo para entrar no escopo (`asset.reclassify` já é de administrador). Quem concede o grant nunca é o próprio beneficiário.

### Auditoria (sem comandos nem parâmetros, só ids e códigos; DEC-105)

`change.previewed|requested|confirmed|prepared|started|verifying|completed|failed|uncertain|cancelled|cancel_requested|resolved|late_report|cycle_blocked|cycle_released`, `change_settings.updated`; no `confirmed`: usuário, `authorization_kind`, TOTP usado (`yes/no`, nunca o código).

### Invariantes de segurança

1. Operador sem grant ⇒ `403` na prévia, na criação e na confirmação; com grant vencido/revogado entre prévia e confirmação ⇒ `403` (recalculado).
2. `digest` divergente ⇒ `409 preview_stale`; a mudança executada é a prévia confirmada, não outra.
3. Mudança concorrente no ativo ⇒ `409 asset_busy`, com teste de corrida determinístico (transação aberta segurando a linha).
4. Retry da confirmação idempotente e sem duplo efeito; reentrega do relatório do AGENT não fecha duas vezes.
5. Nada repete `uncertain`; job iniciado **ou, com `offline_ok`, entregue** nunca é redespachado nem fechado por lease (DEC-128 #5; seção "Job `change.apply`"). Relatório tardio do mesmo AGENT/ficha é aceito e auditado; o de outro é recusado.
6. Nenhum segredo em `changes`, `change_events`, resposta, auditoria, outbox ou job (varredura ponta a ponta com senha plantada; o teste precisa achá-la quando plantada).
7. Isolamento: ativo, grant, prévia, mudança e relatório de **outra organização/outro AGENT/ficha antiga** recusados (LIÇÕES 2).
8. Telnet com uma só chave ligada: prévia `blocked(telnet_not_enabled)`.
9. Reconhecer o alerta de ciclo **não** libera o bloqueio; só `automation.manage` libera (Operador com `alert.acknowledge` recebe `403` na liberação).
10. Cancelar mudança `offline_ok` entregue nunca produz `cancelled` sem prova (relatório `refused` ou fim da janela com `uncertain`).

### Provas exigidas

`tests/changes.rs` (banco, `REQUIRE_DB=1`): máquina de estados completa (cada transição proibida por API, SQL e dono); matriz de grant (operador sem grant 403; grant de outro escopo; vencido; revogado; administrador **sem** grant 403, DEC-126 #4; com grant 200); TOTP (ausente, errado, reusado, org com `totp_required=false`); prévia divergente; corrida; confirmação idempotente; ciclo (4.ª bloqueada, controle positivo na 3.ª, reconhecimento libera); `uncertain` só sai por `resolve`; relatório de outro AGENT/ficha antiga; snapshot falho não escreve; `restore` sem capacidade recusado; Telnet com uma chave; **job `change.apply` com `offline_ok` entregue, lease vencida e AGENT que inicia sem `JobStart`: não é redespachado nem fechado, e o relatório tardio (`applied`) leva `prepared`/`uncertain` a `verifying` com auditoria** (o teste usa o `JobAssignment` real e a lease do relógio injetado); sem `offline_ok`, lease sem `JobStart` ⇒ `failed(delivery_expired)`; cancelar `offline_ok` entregue ⇒ `cancel_requested` + revogação, não `cancelled`; mudança manual sem `rule_id` (concluída por coleta; coleta falha ⇒ `applied_unverified`); `POST changes/{id}/preview` em `approval` e em prévia vencida; ciclo contando `approval` cancelada (4.ª não nasce) e liberação só por `automation.manage`; TOTP com bloqueio e retomada. **Mutações:** grant dispensado para administrador; `digest` não recomputado; trava por ativo; contagem do ciclo sem as bem-sucedidas **ou sem `approval`**; TOTP pulado; `uncertain→started` aceito; liberação de trava em `uncertain`; **`change.apply` redespachado por lease vencida; `cancel_unanswered` aplicado a job `offline_ok`; reconhecer alerta liberando o ciclo**.

### Dependências e riscos

Depende de 03-T13 (snapshot por coleta imediata; a extensão de `dispatch.rs`/`jobs.rs` para `change.apply` é **desta** tarefa, único escritor, índice "Donos dos ganchos") e do canal de relatório de T6; "automático" só fecha com T7. Risco: verificação por nova coleta atrasa em equipamento lento (janela provisória); sem `error_patterns` e sem personas de escrita no laboratório nada é provável em E3 (T15).
