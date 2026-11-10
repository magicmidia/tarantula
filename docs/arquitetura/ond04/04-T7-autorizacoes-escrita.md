> Parte do [CONTRATO-OND-04](../CONTRATO-OND-04.md) (índice, matriz de permissões, regras transversais e perguntas abertas). Um arquivo por tarefa: trilhas paralelas editam arquivos diferentes. **Rascunho (04-T1), corrigido após a revisão do Sênior. Revisão do Sênior obrigatória.**

## Autorizações de escrita, tetos e automação (04-T7)

Fontes: DEC-019/020/026/035/036/038/071/126 #4/128 #4/129 (P-47), ARQUITETURA ("Autorizações amarram ação/modelo, escopo, validade e pré-condições; habilitar transporte ou escrita offline não as substitui"), 02-T13 (pacote assinado, Ed25519, `key_id`, piso de revisão), 03-T14 (agenda: autorização é ato do administrador, validade e teto), 01R-T5 (grants). Código novo: `Tarantula-SERVER/src/write_authorizations.rs`, `automation.rs`, `Tarantula-AGENT/src/write_gate.rs`, migração `0250_write_authorizations.sql`, `tests/write_authorizations.rs`, `Tarantula-AGENT/tests/write_gate_e2e.rs`. A migração do AGENT (`write_authorization_uses`) vai na faixa do T6 (0015–0019). Decisões do responsável: DEC-130 (#1 offline só executa o que o SERVER criou e autorizou; #2 autorização de automação sem grant de outro administrador; #3 tetos).

### Princípios

- **Toda** escrita no AGENT, online ou offline, exige uma `WriteAuthorization` assinada: um único portão (`write_gate`), uma só prova. A diferença é a validade e o `offline_ok`.
- **Escrita offline bloqueada por padrão (DEC-020):** `offline_ok = true` só é emitido se a organização habilitou (`write_policy.offline_write_enabled`), o tipo de ação tem teto > 0 **e** quem confirmou/autorizou pediu `allow_offline` explicitamente. Sem `offline_ok` o AGENT só escreve com **`JobStart` aceito pelo SERVER** (sessão viva, estado e grant recalculados agora).
- **Prazo explícito dentro do teto (DEC-035):** cada autorização tem `valid_until` ≤ `issued_at + teto(org, tipo)`; o teto é verificado no SERVER **e no banco** (nem o dono passa) e, no AGENT, contra uma constante de instalação (`MAX_WRITE_AUTH_SECONDS`).
- **Sem renovação por reinício, retransmissão ou relatório tardio** (DEC-035/036): reenviar a mesma autorização não a amplia; renovar é **nova** autorização (nova emissão, novo `id`, novo ato auditado).
- **Detecção/decisão offline é do SERVER** na v1 (DEC-130 #1): `trigger = delivered_change` é o único aceito; `rule_violation` é reservado e recusado pelo AGENT.

### `WriteAuthorization` (assinada)

Mensagem Protobuf `WriteAuthorizationBody` dentro de um envelope `{body, signature, key_id}`. A assinatura **Ed25519 do SERVER** cobre exatamente os bytes de `body` com rótulo de domínio próprio `tarantula/write-authorization/signature/v1\0` (distinto do rótulo do pacote e de credenciais) e prefixo de tamanho; o AGENT verifica **antes** de decodificar qualquer campo (mesma disciplina de `operation_package`). Chaves: as do pacote (até 2, por `key_id`); chave revogada ⇒ recusa.

| Campo | Conteúdo |
|---|---|
| `id` | 16 bytes aleatórios; **uso único** no AGENT (`write_authorization_uses`) |
| `organization_id`, `agent_instance_id`, `asset_id` | só vale para essa organização, esse AGENT e esse ativo (que o pacote atribui a ele) |
| `change_id`, `attempt` | a mudança de T5 (um `attempt` por autorização) |
| `model_sha256`, `action_digest` | modelo publicado e *digest* dos passos renderizados (T5/T6) |
| `expected_base_sha256` | *hash* da normalizada que o SERVER avaliou; obrigatório (mudança sobre estado diferente é recusada pelo AGENT). **Nunca sai em resposta de API a quem não é administrador, em auditoria ou em outbox** (índice, regra 12; `0150_config_ingest.sql:67`): a API de `write-authorizations` não o mostra |
| `origin` | `manual` \| `approval` \| `automatic` |
| `authorized_by` | usuário (manual/approval) ou id da autorização de automação |
| `action_type` | `remediation` \| `restore` \| `manual` (os tipos do teto) |
| `offline_ok` | bool (acima) |
| `trigger` | `delivered_change` (v1) |
| `issued_at`, `not_before`, `valid_until` | segundos Unix do SERVER; intervalo `[not_before, valid_until)`; `valid_until − issued_at ≤ MAX_WRITE_AUTH_SECONDS` |
| `verify_read` | autoriza a leitura de verificação/reconciliação no mesmo contexto |
| `transport`, `telnet_org_enabled`, `telnet_asset_enabled`, `approved_host_keys` | o que o `write_gate` precisa para decidir **sem o pacote**: transporte (`ssh`\|`telnet`), as duas chaves de Telnet (DEC-038; Telnet exige as duas verdadeiras) e as impressões digitais de chave de host aprovadas (≤ 4) **no instante da emissão**. Em organização suspensa o pacote vem vazio (DEC-071) e estes campos são a única fonte; ver verificação |

**Verificação no AGENT, em ordem, falha fechada** (cada uma com código de T6 e teste com controle positivo): assinatura e chave vigentes; organização/AGENT/ativo; `not_before ≤ agora < valid_until` (vencida ⇒ `refused(expired)`; DEC-026: nunca usar vencida); uso único (replay ⇒ `replay`); revogação conhecida (`revoked`); `model_sha256` igual ao do pacote vigente **quando o pacote da organização está ativo e lista o ativo** (divergência ⇒ `model_mismatch`); Telnet com as duas chaves (do pacote ativo; divergência entre pacote e autorização ⇒ recusa); `offline_ok` se não há sessão; credencial vigente no cofre; **expiração do pacote (DEC-026 B/A)**: com `expiration_policy = organization` e pacote/itens vencidos, **toda** escrita da organização é recusada (`organization_expired`); com `affected_operations` (padrão), só a que depende de item vencido. **Tempo comprovado (DEC-036) e espaço (DEC-025) não são recusa:** relógio não provado ou disco pausado **adiam** a execução sem renovar prazo e sem fechar o job (T6 etapa 1); só a **vencida comprovada** é recusa terminal. Nunca executa por "provavelmente válido".

**Pacote vazio ou organização suspensa (escolha de desenho: a `WriteAuthorization` carrega o necessário).** Organização suspensa emite pacote **vazio** (DEC-071): "ativo servido", modelo, Telnet e chaves de host **não** podem vir do pacote. O gate então confia nos campos assinados da própria autorização (`asset_id`, `model_sha256`, `transport`, `telnet_*`, `approved_host_keys`), tomados no **aceite**, e **não** trata o pacote vazio como revogação: trabalho aceito conserva autorização e validade (DEC-071). Com pacote **ativo** que lista o ativo, ele prevalece em qualquer divergência (modelo diferente, Telnet desligado, chave de host trocada ⇒ recusa). O pacote ganha o campo aditivo `organization_state` (`active`\|`suspended`) para o AGENT distinguir pacote vazio por suspensão de pacote vazio por ativo removido (ativo removido ⇒ `refused(scope)`). O Administrador global pode cancelar `authorized`/`prepared` (T5). Teste: organização suspensa depois do aceite, AGENT com pacote vazio executa com a autorização; ativo removido do pacote ativo é recusado; pacote ativo com Telnet desligado recusa mesmo com a autorização dizendo o contrário.

### Tetos (DEC-035) — valores provisórios e configuráveis (DEC-130 #3)

| Item | Valor provisório |
|---|---|
| Máximo da instalação (`MAX_WRITE_AUTH_SECONDS`, código fixo) | 7 dias |
| Teto padrão por organização e tipo | `remediation` (correção automática) 24 h, `restore` 4 h, `manual` 4 h (DEC-130 #3) |
| Janela da autorização **online** (sem `offline_ok`) | 15 min (provisório; a DEC-130 não a cita) |
| Teto mínimo configurável | 15 min; `0` = tipo sem escrita offline |

A organização só **reduz** (`≤ máximo da instalação`); baixar o teto não encurta o que já foi emitido (revogar), só limita as novas — mesmo critério de `operator_grants`. Autorização com `offline_ok` e `valid_until` acima do teto vigente na emissão é recusada (`400 above_ceiling`) e não nasce.

### Autorização de automação (P-47)

`automation_authorizations`: escopo (organização/site/tags/ativos), política+regra (`auto: true`, T2), tipo de ação, `valid_until` **obrigatório**, ≤ teto do tipo, `allow_offline`, `authorized_by`; **imutável**: renovar/alterar é a próxima revisão (guarda no molde de `schedule_revisions_guard`: revisão = próxima, lápide final, autorização herdada ou dada **agora** pelo ator, no futuro e dentro do teto). **Quem pode criá-la/renová-la (DEC-130 #2):** o Administrador da organização com `automation.manage`; **o ato dele basta e é auditado, sem grant `change.apply` concedido por outro administrador** (a agenda de 03-T14 também dispensa). O Administrador global mantém grant (Pergunta 19). Isto **não** muda a mudança manual: operador continua exigindo grant (DEC-126 #4).

Vale só se, **ao disparar**, todas as travas de T5/T2 valem, a organização tem `automation_enabled` **e o vínculo de `authorized_by` com a organização segue ativo** (usuário não suspenso, vínculo não revogado, ainda Administrador da organização). Vínculo caído ⇒ **não dispara** (`automation.skipped(owner_inactive)` auditado e `inactive_owner` visível na listagem), sem herança: outro administrador precisa renovar. Depois do aceite da mudança vale a janela aceita (DEC-071), mesmo se o autorizador cair. A autorização de automação **não** é grant de operador e nunca herda um: cada correção automática nasce em nome de `authorized_by` (como a agenda, 03-T14) e emite sua `WriteAuthorization` curta.

**Consequência do teto (DEC-035/DEC-130):** o prazo da autorização de automação é ≤ o teto do tipo `remediation` (24 h, provisório) e reinício/retransmissão não renovam; **sem grant, o administrador tem de renová-la a cada ≤ 24 h** para a correção automática continuar. Mantido como está; um teto **próprio e configurável** para o prazo da autorização de automação (`write_ceilings` com `action_type = automation`, ≤ máximo da instalação) é a Pergunta 17 do índice.

### Estados da `write_authorizations` (SERVER)

`issued → delivered → used` \| `expired` \| `revoked`. `used` só por relatório do AGENT da autorização; `expired` por prazo (instante central); `revoked` por ato de administrador ou por cancelamento da mudança. Final: `used`, `expired`, `revoked`. **Relatório de autorização já `expired`/`revoked`** (o AGENT executou offline ou antes da revogação, relatório tardio de T5) é **aceito e registrado** em `write_authorization_reports` **sem** mudar o estado final (DEC-071; nada de `expired → used`). Proibido: `expired/revoked/used → qualquer`; emitir para mudança fora de `authorized`/`prepared`; segunda emissão ativa para a mesma mudança/`attempt`; alterar campo assinado depois de emitida (gatilho congela o conteúdo).

### Reconciliação do que foi feito offline

Ao voltar a sessão o AGENT envia o relatório T6 com `offline = true`. O SERVER (`reconcile_offline_change`) confere: autorização existe, `id`/AGENT/ativo/`action_digest` iguais, e fecha o job/mudança como qualquer relatório (T5: com `offline_ok` o SERVER nunca viu `started`, então o relatório leva `prepared` — ou `uncertain(offline_no_report)`, se a janela já passou — a `verifying`/`failed`/`uncertain`; job `offline_ok` entregue nunca é fechado por lease). Como o relógio do AGENT não é autoridade, **não** se pode provar que a execução ocorreu dentro do prazo: o SERVER registra `time_proof` e, se a autorização já estava vencida quando o relatório chegou e `time_proof ≠ trusted`, marca `late_unverified` e abre alerta `change_offline_unverified` — o relatório é **aceito** (não se desfaz o que foi feito) mas fica visível e auditado. Nunca renova nada.

### Dados (migração 0250)

`write_policy` (organização: `offline_write_enabled` **padrão false**, `automation_enabled` **padrão false**, quem/quando; ligar exige TOTP com a trava `reauth_throttles` de T5, índice regra 13), `write_ceilings` (organização, `action_type`, `max_validity_seconds`, `set_by`; ≤ máximo da instalação por `CHECK` e gatilho), `automation_authorizations` + `automation_authorization_revisions` (imutável), `write_authorizations` (emitidas: ids, mudança, AGENT, ativo, digests, instantes, `offline_ok`, estado; conteúdo congelado), `write_authorization_reports` (conferências de reconciliação). RLS `FORCE`; runtime sem `UPDATE` de conteúdo; rotinas `SECURITY DEFINER`/`PTA20`: `write_authorization_issue`, `write_authorization_revoke`, `reconcile_offline_change`.

### API (sob `/api/v1/organizations/{o}/`)

| Rota | Capacidade | Efeito |
|---|---|---|
| `GET|PUT write-policy` | `write_policy.manage` | liga/desliga escrita offline e automação da organização (`If-Match`; ligar exige TOTP; audita) |
| `GET|PUT write-ceilings` | `write_policy.manage` | tetos por tipo (`If-Match`); acima do máximo `400` |
| `GET|POST automation-authorizations`, `GET|PUT|DELETE …/{id}` | `automation.manage` (**sem** grant de outro administrador, DEC-130 #2) | autorização de automação; `PUT` = nova revisão, `DELETE` = lápide; a resposta mostra `inactive_owner` |
| `GET write-authorizations`, `GET …/{id}` | `change.read` | emitidas (sem bytes assinados nem *hash*; só estado, prazo, tipo, `offline_ok`) |
| `POST write-authorizations/{id}/revoke` | `change.manage` | revoga emitida ainda `issued/delivered` |

### Matriz (T-04)

| Capacidade | Admin. global | Admin. org. | Operador | Leitor |
|---|---|---|---|---|
| `write_policy.manage` | A* | A | — | — |
| `automation.manage` | G (Pergunta 19) | A (sem grant, DEC-130 #2) | — | — |
| `change.read` / `change.manage` | A / A* | A / A | A / — | A / — |

### Auditoria

`write_policy.updated` (campos alterados, nunca valores sensíveis), `write_ceiling.updated`, `automation.created|updated|removed|used|skipped` (`skipped` com `owner_inactive`), `write_authorization.issued|expired|revoked|reconciled|late_unverified` (ids, tipo, prazo, `offline_ok`; nunca *digest* de comando).

### Invariantes de segurança

1. Acima do teto recusada **no SERVER e no banco** e, com prazo > máximo da instalação, **no AGENT** mesmo com assinatura válida.
2. Vencida e não vencida: controle positivo no mesmo cenário (a de dentro do prazo executa). Replay do mesmo `id` ⇒ recusado.
3. Relógio não provado **adia** (sem `JobFinish`, T6 etapa 1) e não renova (teste: relógio injetado nos dois lados; retomada com prova não amplia o prazo; depois do prazo, `refused(expired)`).
4. Assinatura de outro rótulo (a do pacote) não vale como autorização; corpo alterado em um byte não vale.
5. Autorização de outra organização/AGENT/ativo/modelo/ação ⇒ recusada.
5b. Automação: o vínculo de `authorized_by` caído (revogado/suspenso) antes do disparo ⇒ não dispara; depois do aceite, a mudança continua pela janela aceita.
5c. Relatório de autorização `expired`/`revoked` é aceito e registrado sem reabrir o estado final.
6. Escrita offline desligada por padrão (DEC-020): sem `offline_write_enabled` o SERVER **não emite** `offline_ok`; um AGENT que receba `offline_ok` sem sessão e sem esse estado no pacote também recusa se a organização não o habilitar (campo `offline_write_enabled` entra no pacote, aditivo).
7. Reinício/retransmissão não renova (reenvio do mesmo `id` mantém `valid_until`).

### Provas exigidas

`tests/write_authorizations.rs` e `write_gate_e2e.rs`: tetos (no limite e acima, SERVER e banco), vencida, não iniciada (`not_before`), replay, adulterada (1 byte), rótulo trocado (**um `WriteAuthorizationBody` íntegro e válido, assinado com o rótulo do pacote**, não um corpo qualquer: um corpo de pacote falharia na decodificação e esconderia a mutação), chave revogada, tempo não confiável e recuperação, DEC-071 com organização suspensa (pacote vazio: executa pela autorização; pacote ativo divergente: recusa), offline negado por padrão, offline habilitado + autorizado (controle positivo), reconciliação (`late_unverified`), isolamento entre duas organizações e dois AGENTs, matriz. **Mutações:** teto no banco; uso único; `time_untrusted` tratado como confiável **ou como recusa terminal**; gate lendo o estado da organização (em vez da janela aceita); autorização de automação sem checar o vínculo de `authorized_by`; grant exigido de novo do administrador da organização (contra DEC-130 #2); `offline_ok` emitido com a organização desligada; rótulo de domínio igual ao do pacote (**o teste que a mata assina um corpo `WriteAuthorizationBody` válido com o rótulo do pacote e exige `refused`; sem isso a mutação sobrevive**); reemissão com o mesmo prazo ampliada.

### Dependências e riscos

Depende de T5 (mudança), T6 (executor), 02-T13/T14 (pacote, tempo comprovado). Risco: sem motor de regras no AGENT (DEC-130 #1) a "correção automática offline" não é autônoma na v1; revogação durante isolamento só é conhecida na reconexão (limitada pela validade, ARQUITETURA); valores de teto são provisórios.
