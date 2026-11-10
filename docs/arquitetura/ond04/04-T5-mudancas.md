> Parte do [CONTRATO-OND-04](../CONTRATO-OND-04.md) (índice, matriz de permissões, regras transversais e perguntas abertas). Um arquivo por tarefa: trilhas paralelas editam arquivos diferentes. **Rascunho (04-T1). Revisão do Sênior obrigatória.**

## Mudanças e correções no SERVER (04-T5)

Fontes: DEC-019/020/035/036/038/071/074/126 #4/129 (P-42, P-47), ARQUITETURA ("Restauração/correção usa ação publicada… Comparar estado esperado antes de aplicar… Travar operações conflitantes por ativo e limitar tentativas/ciclos"), 03-T2 (`jobs`, lease, fencing, `uncertain`), 03-T13 (`dispatch`), 03-T3 (`actions`, `Param::accepts`, `preconditions`, capacidade `config.restore`), 01R-T5 (grants `change.apply`). Código novo: `Tarantula-SERVER/src/changes.rs` (+ `changes_api.rs`), migração `0230_changes.sql`, `tests/changes.rs`. O executor no AGENT é [04-T6](04-T6-executor-agente.md); a assinatura/tetos, [04-T7](04-T7-autorizacoes-escrita.md).

### Princípios

- **Uma mudança = um ativo, uma lista ordenada de 1–20 passos** (`{action, params, rule_id?}`): "Corrigir tudo" de um ativo é **uma** mudança, uma prévia, uma confirmação, uma trava, um relatório (Pergunta 13).
- **O comando nasce do modelo**, renderizado por `Param::accepts` + `{{param}}` (o AGENT renderiza de novo do modelo assinado e compara o *digest*; discordância ⇒ recusa). A política só **referencia** ação.
- **Duas camadas de autorização** (índice, regra 1): grant `change.apply` de quem confirma, recalculado a cada passo, **e** `WriteAuthorization` verificada no AGENT. Escrita offline bloqueada por padrão (DEC-020).
- Transporte de escrita: SSH e Telnet (sessão). Telnet exige **as duas chaves** (organização e ativo, DEC-038) na prévia, na confirmação e no AGENT. REST/SNMP não escrevem na v1 (Pergunta 7). Ação sem `error_patterns` no modelo não é gravável (`action_not_writable`; Pergunta 6).
- `restore` (DEC-019): o modelo v1 **não consegue expressar** enviar o corpo de uma versão (parâmetro ≤ 256 caracteres, comando ≤ 512; a versão sanitizada também não tem os segredos). O contrato prevê a mudança `restore` (alvo = `version_id`, comparação de estado-base, verificação pelo diff 03-T15), mas ela fica **desligada (`restore_unsupported`)** até a Pergunta 6 definir o passo de modelo que envia o conteúdo bruto da versão pelo canal de artefatos (ticket preso à mudança e ao *hash* na `WriteAuthorization`). Sem atomicidade prometida; sem rollback automático. A máquina de estados e o resto da tarefa não dependem disso.

### Estados

`requested → authorized → prepared → started → verifying → completed`; saídas `failed`, `uncertain`, `cancelled`. Terminais: `completed`, `failed`, `cancelled`. `uncertain` só sai por `resolve` (pessoa).

| De → para | Quem/condição | Efeito | Proibido (gatilho `changes_guard` + `UPDATE` condicional) |
|---|---|---|---|
| ∅ → `requested` | `POST /changes` com prévia válida (usuário com grant) **ou** sistema (política com aprovação, T3→T5) | linha + passos, trava do ativo, `change.requested` | outro `requested..uncertain` aberto no ativo (índice único parcial); ativo excluído; organização suspensa |
| `requested` → `authorized` | `confirm` (usuário com grant **recalculado**, TOTP se `change_settings.totp_required`, motivo ≥ 3 caracteres, `digest` igual ao recalculado) **ou** automático com autorização de automação vigente (T7) | `authorized_by`, `authorization_kind` (`user`\|`automation`), job criado (DEC-071: aqui é o **aceite**, com recibo/ID) | confirmar com prévia vencida (10 min, provisório) ou com `digest` divergente (`409 preview_stale`); confirmar sem grant; confirmador sem vínculo ativo |
| `authorized` → `prepared` | coleta de **snapshot** (03-T13 `accept_collection_job`, `origin=change_snapshot`) concluída e **estado-base igual** ao da prévia; pré-condições do modelo satisfeitas | `base_config_version_id` fixado; ticket da versão segurado contra a retenção (`hold_version`, 03-T16) | seguir com snapshot falho ou versão-base diferente da prévia ⇒ `failed(precondition_changed)` + reavaliação |
| `prepared` → `started` | despacho ao AGENT (`JobAssignment kind=change.apply`, ficha de *fencing*) e **`JobStart` aceito** (online) ou início offline autorizado (T7) | `started_at`; a partir daqui nada cancela o efeito | despachar sem `WriteAuthorization`; redespachar um job **iniciado** |
| `started` → `verifying` | relatório `applied` do AGENT | nova coleta + avaliação (verificação) | pular a verificação |
| `verifying` → `completed` | regra(s) `compliant` (ou, em `restore`, versão-alvo igual à corrente normalizada) | libera trava; contagem de ciclo | concluir sem verificação |
| `verifying` → `failed(verification_failed)` | regra ainda em `violation`/`insufficient_data` após a janela de verificação (3 min, provisório) | alerta `change_failed`; **sem rollback** | repetir sozinho |
| `started` → `failed` | relatório `rejected` (efeito nulo provado) ou `partial` (`partial_effect=true`) | alerta `change_failed` (`partial` = crítico) | repetir |
| `started` → `uncertain` | lease/sessão perdidos, `uncertain` do AGENT, queda após envio (T-08, DEC-071) | alerta `change_uncertain`; trava **mantida** | repetir sem decisão; qualquer saída exceto `resolve` |
| `uncertain` → `completed`\|`failed` | `resolve` (`change.manage`, TOTP) com `decision` e nota; ou **reconciliação por leitura** do AGENT que prova o estado esperado (→ `completed`, `reconciled=true`) | libera trava | `retry`; resolver sem decisão |
| `requested`/`authorized`/`prepared` → `cancelled` | solicitante (se ainda tem grant) ou `change.manage` | libera trava; nada foi escrito | cancelar `started`/`verifying` (`409 change_in_progress`; cancelamento não desfaz efeito, ARQUITETURA); cancelar terminal |

Qualquer outra transição (pular estado, voltar, sair de terminal, `completed`→algo) é recusada **no banco**, com teste por SQL direto e pelo dono. Cada transição grava um passo imutável.

### Prévia

`POST /changes/preview` `{asset_id, steps | rule_refs, restore?: {version_id}}` devolve, sem efeito: modelo e `model_sha256`, **comandos renderizados** (sem segredo: parâmetros de ação não são secretos e passam pela varredura), pré-condições avaliadas (`met\|unmet`), **diff esperado** (`restore`: diff real entre a normalizada corrente e a alvo, 03-T15; correção: linhas esperadas da regra, rotulado `predicted`), impacto (transporte, tempo máximo do modelo, "fora da janela" se houver janela, T12), `base_config_version_id`, `expires_at` e `digest = SHA-256("tarantula/change-preview/v1" ‖ org ‖ ativo ‖ model_sha256 ‖ passos canônicos ‖ comandos ‖ base_version ‖ pré-condições)`. Pré-condição não satisfeita ⇒ `blocked: [códigos]`, sem `digest` (não confirmável). A prévia é salva (`change_previews`, 10 min) para o `digest` poder ser **recomputado** na confirmação com o estado de agora; qualquer divergência ⇒ `409 preview_stale`.

### Travas e ciclo

- **Trava por ativo:** uma mudança aberta (`requested`…`uncertain`) por ativo; coletas do ativo continuam, mas a de snapshot da mudança tem precedência; mudança `uncertain` bloqueia novas até `resolve`.
- **Ciclo (P-47/índice regra 4):** `change_cycles(org, ativo, política, regra)` conta mudanças **automáticas** criadas em 24 h **corridas**, incluindo as que falharam, ficaram incertas e as bem-sucedidas (uma regra que é desfeita de fora e reaplicada em volta é o ciclo que se quer conter). A 4.ª não nasce: grava `cycle_blocked`, abre alerta `remediation_cycle_exhausted` e **bloqueia a regra no ativo até alguém reconhecer o alerta** (zera a contagem; provisório). Mudança manual não conta e nunca é bloqueada pelo ciclo.
- **Concorrência:** criação, confirmação e despacho sob trava consultiva por ativo, relendo grant, estado da organização, versão-base e capacidade do modelo **sob a trava** (LIÇÕES 3); a validade julga o início, não só o aceite.

### Dados (migração 0230)

`changes` (id, organização, ativo, `origin manual\|approval\|automatic`, `state`, `row_version`, solicitante, confirmador, `authorization_kind`, `reason`, `model_sha256`, `base_config_version_id`, `result_version_id` (a versão registrada pela coleta de verificação; é o que distingue mudança do Tarântula de mudança "externa", T12), `preview_digest`, `partial_effect`, `reconciled`, `attempt`, `closed_code`, timestamps `clock_timestamp()`), `change_steps_def` (passos congelados: ordem, `action`, `params` jsonb, `rule_id`, `policy_id`), `change_events` (trilha **imutável** de transições; sem `UPDATE`/`DELETE` nem para o dono), `change_previews`, `change_cycles`, `change_settings` (por organização: `totp_required` **padrão true**, quem mudou). RLS `FORCE`, FKs compostas, `PTA20`. Rotinas `SECURITY DEFINER` com `search_path` fixo: `change_request`, `change_confirm`, `change_transition`, `change_resolve`. O relatório do AGENT fecha a mudança na **mesma transação** que fecha o job (como `dispatch::finish`), só do AGENT da ficha, com a mesma `change_id`/`attempt`.

### API (sob `/api/v1/organizations/{o}/`)

| Rota | Capacidade | Efeito |
|---|---|---|
| `POST changes/preview` | `change.apply` (grant cobrindo o ativo) | prévia |
| `POST changes` | `change.apply` | cria `requested` (`{preview_id, digest, reason}`, `Idempotency-Key`) |
| `GET changes`, `GET changes/{id}` | `change.read` | lista (cursor; `state`, `asset`, `origin`, `rule`) e detalhe com eventos; **comandos renderizados**, sem segredo |
| `POST changes/{id}/confirm` | `change.apply` (o solicitante pode confirmar a própria mudança **manual**; Pergunta 12) | `{digest, totp_code?, allow_offline?, reason}` + `If-Match`; `Idempotency-Key`: a repetição devolve o mesmo resultado, não confirma duas vezes |
| `POST changes/{id}/cancel` | `change.apply` (solicitante) ou `change.manage` | `If-Match` |
| `POST changes/{id}/resolve` | `change.manage` | `{decision: completed\|failed, note}`, TOTP, `If-Match` |
| `GET|PUT change-settings` | `write_policy.manage` | `totp_required` (desligar exige TOTP e é auditado; padrão ligado) |

`401` → `404` → `403` → `400`. TOTP incorreto/reusado: `403 reauthentication_failed` (reusa o contador e o bloqueio de `credentials.rs`; passo já usado não vale de novo). Organização suspensa: prévia/solicitar/confirmar `403`; `cancel` por `change.manage` continua (DEC-071/Pergunta 11).

### Matriz (T-04)

| Capacidade | Admin. global | Admin. org. | Operador | Leitor |
|---|---|---|---|---|
| `change.read` | A | A | A | A |
| `change.apply` (prévia, solicitar, confirmar) | G | G | G | — |
| `change.manage` (cancelar alheia, resolver) | A* | A | — | — |
| `write_policy.manage` (`change-settings`) | A* | A | — | — |

Grant de operador escopado por tag/site/ativo **não** autoriza mudar a tag/site do ativo para entrar no escopo (`asset.reclassify` já é de administrador). Quem concede o grant nunca é o próprio beneficiário.

### Auditoria (sem comandos nem parâmetros, só ids e códigos; DEC-105)

`change.previewed|requested|confirmed|prepared|started|verifying|completed|failed|uncertain|cancelled|resolved|cycle_blocked`, `change_settings.updated`; no `confirmed`: usuário, `authorization_kind`, TOTP usado (`yes/no`, nunca o código).

### Invariantes de segurança

1. Operador sem grant ⇒ `403` na prévia, na criação e na confirmação; com grant vencido/revogado entre prévia e confirmação ⇒ `403` (recalculado).
2. `digest` divergente ⇒ `409 preview_stale`; a mudança executada é a prévia confirmada, não outra.
3. Mudança concorrente no ativo ⇒ `409 asset_busy`, com teste de corrida determinístico (transação aberta segurando a linha).
4. Retry da confirmação idempotente e sem duplo efeito; reentrega do relatório do AGENT não fecha duas vezes.
5. Nada repete `uncertain`; job iniciado nunca é redespachado (DEC-128 #5).
6. Nenhum segredo em `changes`, `change_events`, resposta, auditoria, outbox ou job (varredura ponta a ponta com senha plantada; o teste precisa achá-la quando plantada).
7. Isolamento: ativo, grant, prévia, mudança e relatório de **outra organização/outro AGENT/ficha antiga** recusados (LIÇÕES 2).
8. Telnet com uma só chave ligada: prévia `blocked(telnet_not_enabled)`.

### Provas exigidas

`tests/changes.rs` (banco, `REQUIRE_DB=1`): máquina de estados completa (cada transição proibida por API, SQL e dono); matriz de grant (operador sem grant 403; grant de outro escopo; vencido; revogado; administrador **sem** grant 403, DEC-126 #4; com grant 200); TOTP (ausente, errado, reusado, org com `totp_required=false`); prévia divergente; corrida; confirmação idempotente; ciclo (4.ª bloqueada, controle positivo na 3.ª, reconhecimento libera); `uncertain` só sai por `resolve`; relatório de outro AGENT/ficha antiga; snapshot falho não escreve; `restore` sem capacidade recusado; Telnet com uma chave. **Mutações:** grant dispensado para administrador; `digest` não recomputado; trava por ativo; contagem do ciclo sem as bem-sucedidas; TOTP pulado; `uncertain→started` aceito; liberação de trava em `uncertain`.

### Dependências e riscos

Depende de 03-T13 (snapshot por coleta imediata) e do canal de relatório de T6; "automático" só fecha com T7. Risco: verificação por nova coleta atrasa em equipamento lento (janela provisória); sem `error_patterns` e sem personas de escrita no laboratório nada é provável em E3 (T15).
