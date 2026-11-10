> Parte do [CONTRATO-OND-04](../CONTRATO-OND-04.md) (índice, matriz de permissões, regras transversais e perguntas abertas). Um arquivo por tarefa: trilhas paralelas editam arquivos diferentes. **Rascunho (04-T1). Revisão do Sênior obrigatória.**

## Autorizações de escrita, tetos e automação (04-T7)

Fontes: DEC-019/020/026/035/036/038/071/126 #4/128 #4/129 (P-47), ARQUITETURA ("Autorizações amarram ação/modelo, escopo, validade e pré-condições; habilitar transporte ou escrita offline não as substitui"), 02-T13 (pacote assinado, Ed25519, `key_id`, piso de revisão), 03-T14 (agenda: autorização é ato do administrador, validade e teto), 01R-T5 (grants). Código novo: `Tarantula-SERVER/src/write_authorizations.rs`, `automation.rs`, `Tarantula-AGENT/src/write_gate.rs`, migração `0250_write_authorizations.sql`, `tests/write_authorizations.rs`, `Tarantula-AGENT/tests/write_gate_e2e.rs`. A migração do AGENT (`write_authorization_uses`) vai na faixa do T6.

### Princípios

- **Toda** escrita no AGENT, online ou offline, exige uma `WriteAuthorization` assinada: um único portão (`write_gate`), uma só prova. A diferença é a validade e o `offline_ok`.
- **Escrita offline bloqueada por padrão (DEC-020):** `offline_ok = true` só é emitido se a organização habilitou (`write_policy.offline_write_enabled`), o tipo de ação tem teto > 0 **e** quem confirmou/autorizou pediu `allow_offline` explicitamente. Sem `offline_ok` o AGENT só escreve com **`JobStart` aceito pelo SERVER** (sessão viva, estado e grant recalculados agora).
- **Prazo explícito dentro do teto (DEC-035):** cada autorização tem `valid_until` ≤ `issued_at + teto(org, tipo)`; o teto é verificado no SERVER **e no banco** (nem o dono passa) e, no AGENT, contra uma constante de instalação (`MAX_WRITE_AUTH_SECONDS`).
- **Sem renovação por reinício, retransmissão ou relatório tardio** (DEC-035/036): reenviar a mesma autorização não a amplia; renovar é **nova** autorização (nova emissão, novo `id`, novo ato auditado).
- **Detecção/decisão offline é do SERVER** na v1 (Pergunta 1): `trigger = delivered_change` é o único aceito; `rule_violation` é reservado e recusado pelo AGENT.

### `WriteAuthorization` (assinada)

Mensagem Protobuf `WriteAuthorizationBody` dentro de um envelope `{body, signature, key_id}`. A assinatura **Ed25519 do SERVER** cobre exatamente os bytes de `body` com rótulo de domínio próprio `tarantula/write-authorization/signature/v1\0` (distinto do rótulo do pacote e de credenciais) e prefixo de tamanho; o AGENT verifica **antes** de decodificar qualquer campo (mesma disciplina de `operation_package`). Chaves: as do pacote (até 2, por `key_id`); chave revogada ⇒ recusa.

| Campo | Conteúdo |
|---|---|
| `id` | 16 bytes aleatórios; **uso único** no AGENT (`write_authorization_uses`) |
| `organization_id`, `agent_instance_id`, `asset_id` | só vale para essa organização, esse AGENT e esse ativo (que o pacote atribui a ele) |
| `change_id`, `attempt` | a mudança de T5 (um `attempt` por autorização) |
| `model_sha256`, `action_digest` | modelo publicado e *digest* dos passos renderizados (T5/T6) |
| `expected_base_sha256` | *hash* da normalizada que o SERVER avaliou; obrigatório (mudança sobre estado diferente é recusada pelo AGENT) |
| `origin` | `manual` \| `approval` \| `automatic` |
| `authorized_by` | usuário (manual/approval) ou id da autorização de automação |
| `action_type` | `remediation` \| `restore` \| `manual` (os tipos do teto) |
| `offline_ok` | bool (acima) |
| `trigger` | `delivered_change` (v1) |
| `issued_at`, `not_before`, `valid_until` | segundos Unix do SERVER; intervalo `[not_before, valid_until)`; `valid_until − issued_at ≤ MAX_WRITE_AUTH_SECONDS` |
| `verify_read` | autoriza a leitura de verificação/reconciliação no mesmo contexto |

**Verificação no AGENT, em ordem, falha fechada** (cada uma com código de recusa de T6 e teste com controle positivo): assinatura e chave vigentes; organização/AGENT/ativo; **tempo comprovado** (DEC-036: relógio não provado ⇒ `refused(time_untrusted)`, **suspende sem renovar**, tenta de novo quando houver prova; nunca executa por "provavelmente válido"); `not_before ≤ agora < valid_until` (vencida ⇒ `expired`; DEC-026: nunca usar vencida); uso único (replay ⇒ `replay`); `model_sha256` igual ao do pacote vigente; Telnet com as duas chaves do pacote; `offline_ok` se não há sessão; credencial vigente no cofre. O pacote suspenso/vazio (organização suspensa) **não** revoga uma autorização já aceita: vale DEC-071 (trabalho aceito conserva autorização e validade), e o Administrador global pode cancelar `authorized`/`prepared` (T5).

### Tetos (DEC-035) — valores provisórios (Pergunta 3)

| Item | Valor provisório |
|---|---|
| Máximo da instalação (`MAX_WRITE_AUTH_SECONDS`, código fixo) | 7 dias |
| Teto padrão por organização e tipo | `remediation` 24 h, `restore` 4 h, `manual` 4 h |
| Janela da autorização **online** (sem `offline_ok`) | 15 min |
| Teto mínimo configurável | 15 min; `0` = tipo sem escrita offline |

A organização só **reduz** (`≤ máximo da instalação`); baixar o teto não encurta o que já foi emitido (revogar), só limita as novas — mesmo critério de `operator_grants`. Autorização com `offline_ok` e `valid_until` acima do teto vigente na emissão é recusada (`400 above_ceiling`) e não nasce.

### Autorização de automação (P-47)

`automation_authorizations`: escopo (organização/site/tags/ativos), política+regra (`auto: true`, T2), tipo de ação, `valid_until` **obrigatório**, ≤ teto do tipo, `allow_offline`, `authorized_by`; **imutável**: renovar/alterar é a próxima revisão (guarda no molde de `schedule_revisions_guard`: revisão = próxima, lápide final, autorização herdada ou dada **agora** pelo ator, no futuro e dentro do teto). Vale só se, **ao disparar**, todas as travas de T5/T2 valem e a organização tem `automation_enabled`. A autorização de automação **não** é grant de operador e nunca herda um: cada correção automática nasce em nome de `authorized_by` (como a agenda, 03-T14) e emite sua `WriteAuthorization` curta.
Exigência de grant do administrador para criá-la: Pergunta 2 (recomendação: sim, `change.apply` cobrindo o escopo, concedido por **outro** administrador).

### Estados da `write_authorizations` (SERVER)

`issued → delivered → used` \| `expired` \| `revoked`. `used` só por relatório do AGENT da autorização; `expired` por prazo (instante central); `revoked` por ato de administrador ou por cancelamento da mudança. Final: `used`, `expired`, `revoked`. Proibido: `expired/revoked/used → qualquer`; emitir para mudança fora de `authorized`/`prepared`; segunda emissão ativa para a mesma mudança/`attempt`; alterar campo assinado depois de emitida (gatilho congela o conteúdo).

### Reconciliação do que foi feito offline

Ao voltar a sessão o AGENT envia o relatório T6 com `offline = true`. O SERVER (`reconcile_offline_change`) confere: autorização existe, `id`/AGENT/ativo/`action_digest` iguais, e fecha o job/mudança como qualquer relatório. Como o relógio do AGENT não é autoridade, **não** se pode provar que a execução ocorreu dentro do prazo: o SERVER registra `time_proof` e, se a autorização já estava vencida quando o relatório chegou e `time_proof ≠ trusted`, marca `late_unverified` e abre alerta `change_offline_unverified` — o relatório é **aceito** (não se desfaz o que foi feito) mas fica visível e auditado. Nunca renova nada.

### Dados (migração 0250)

`write_policy` (organização: `offline_write_enabled` **padrão false**, `automation_enabled` **padrão false**, quem/quando), `write_ceilings` (organização, `action_type`, `max_validity_seconds`, `set_by`; ≤ máximo da instalação por `CHECK` e gatilho), `automation_authorizations` + `automation_authorization_revisions` (imutável), `write_authorizations` (emitidas: ids, mudança, AGENT, ativo, digests, instantes, `offline_ok`, estado; conteúdo congelado), `write_authorization_reports` (conferências de reconciliação). RLS `FORCE`; runtime sem `UPDATE` de conteúdo; rotinas `SECURITY DEFINER`/`PTA20`: `write_authorization_issue`, `write_authorization_revoke`, `reconcile_offline_change`.

### API (sob `/api/v1/organizations/{o}/`)

| Rota | Capacidade | Efeito |
|---|---|---|
| `GET|PUT write-policy` | `write_policy.manage` | liga/desliga escrita offline e automação da organização (`If-Match`; ligar exige TOTP; audita) |
| `GET|PUT write-ceilings` | `write_policy.manage` | tetos por tipo (`If-Match`); acima do máximo `400` |
| `GET|POST automation-authorizations`, `GET|PUT|DELETE …/{id}` | `automation.manage` (+ grant, Pergunta 2) | autorização de automação; `PUT` = nova revisão, `DELETE` = lápide |
| `GET write-authorizations`, `GET …/{id}` | `change.read` | emitidas (sem bytes assinados; só estado, prazo, tipo) |
| `POST write-authorizations/{id}/revoke` | `change.manage` | revoga emitida ainda `issued/delivered` |

### Matriz (T-04)

| Capacidade | Admin. global | Admin. org. | Operador | Leitor |
|---|---|---|---|---|
| `write_policy.manage` | A* | A | — | — |
| `automation.manage` | G (se Pergunta 2 = sim) | A + grant | — | — |
| `change.read` / `change.manage` | A / A* | A / A | A / — | A / — |

### Auditoria

`write_policy.updated` (campos alterados, nunca valores sensíveis), `write_ceiling.updated`, `automation.created|updated|removed|used`, `write_authorization.issued|expired|revoked|reconciled|late_unverified` (ids, tipo, prazo, `offline_ok`; nunca *digest* de comando).

### Invariantes de segurança

1. Acima do teto recusada **no SERVER e no banco** e, com prazo > máximo da instalação, **no AGENT** mesmo com assinatura válida.
2. Vencida e não vencida: controle positivo no mesmo cenário (a de dentro do prazo executa). Replay do mesmo `id` ⇒ recusado.
3. Relógio não provado suspende e não renova (teste: relógio injetado nos dois lados; retomada com prova não amplia o prazo).
4. Assinatura de outro rótulo (a do pacote) não vale como autorização; corpo alterado em um byte não vale.
5. Autorização de outra organização/AGENT/ativo/modelo/ação ⇒ recusada.
6. Escrita offline desligada por padrão: sem `offline_write_enabled` o SERVER **não emite** `offline_ok`; um AGENT que receba `offline_ok` sem sessão e sem esse estado no pacote também recusa se a organização não o habilitar (campo `offline_write_enabled` entra no pacote, aditivo).
7. Reinício/retransmissão não renova (reenvio do mesmo `id` mantém `valid_until`).

### Provas exigidas

`tests/write_authorizations.rs` e `write_gate_e2e.rs`: tetos (no limite e acima, SERVER e banco), vencida, não iniciada (`not_before`), replay, adulterada (1 byte), rótulo trocado, chave revogada, tempo não confiável e recuperação, DEC-071 com organização suspensa, offline negado por padrão, offline habilitado + autorizado (controle positivo), reconciliação (`late_unverified`), isolamento entre duas organizações e dois AGENTs, matriz. **Mutações:** teto no banco; uso único; `time_untrusted` tratado como confiável; `offline_ok` emitido com a organização desligada; rótulo de domínio igual ao do pacote; reemissão com o mesmo prazo ampliada.

### Dependências e riscos

Depende de T5 (mudança), T6 (executor), 02-T13/T14 (pacote, tempo comprovado). Risco: sem motor de regras no AGENT (Pergunta 1) a "correção automática offline" não é autônoma na v1; revogação durante isolamento só é conhecida na reconexão (limitada pela validade, ARQUITETURA); valores de teto são provisórios.
