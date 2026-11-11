> Parte do [CONTRATO-OND-04](../CONTRATO-OND-04.md) (índice, matriz de permissões, regras transversais e perguntas abertas). Um arquivo por tarefa: trilhas paralelas editam arquivos diferentes. **Rascunho (04-T1), corrigido após a revisão do Sênior. Implementado no SERVER em 04-T7 (Pleno): ver [Implementação e prova](#implementação-e-prova-04-t7-pleno); o que a implementação decidiu diferente está lá (a parte do AGENT é da 04-T6 e da trilha EXE2). Revisão do Sênior obrigatória e ainda não feita.**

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
| `transport`, `telnet_org_enabled`, `telnet_asset_enabled`, `approved_host_keys` | o que o `write_gate` precisa para decidir **sem o pacote**: transporte (`ssh`\|`telnet`), as duas chaves de Telnet (DEC-038; Telnet exige as duas verdadeiras) e as impressões digitais de chave de host aprovadas (≤ 4) **no instante da emissão**. Informativos: com o pacote ativo ele prevalece em divergência; organização suspensa não executa (ver "Organização suspensa") |

**Verificação no AGENT, em ordem, falha fechada** (cada uma com código de T6 e teste com controle positivo): assinatura e chave vigentes; organização/AGENT/ativo; `not_before ≤ agora < valid_until` (vencida ⇒ `refused(expired)`; DEC-026: nunca usar vencida); uso único (replay ⇒ `replay`); revogação conhecida (`revoked`); `model_sha256` igual ao do pacote vigente **quando o pacote da organização está ativo e lista o ativo** (divergência ⇒ `model_mismatch`); Telnet com as duas chaves (do pacote ativo; divergência entre pacote e autorização ⇒ recusa); `offline_ok` se não há sessão; credencial vigente no cofre; **expiração do pacote (DEC-026 B/A)**: com `expiration_policy = organization` e pacote/itens vencidos, **toda** escrita da organização é recusada (`organization_expired`); com `affected_operations` (padrão), só a que depende de item vencido. **Tempo comprovado (DEC-036) e espaço (DEC-025) não são recusa:** relógio não provado ou disco pausado **adiam** a execução sem renovar prazo e sem fechar o job (T6 etapa 1); só a **vencida comprovada** é recusa terminal. Nunca executa por "provavelmente válido".

**Organização suspensa: falha fechada de ponta a ponta (decisão do Gerente na revisão da 0251; corrige o texto do rascunho).** A DEC-071 (trabalho aceito segue com a autorização e a validade originais) vale para coletas e jobs comuns, **não para escrita em equipamento**: organização suspensa não recebe o job de mudança (`dispatch_candidates` não devolve nada, 0230), a autorização **não** é revogada por isso (volta a valer, dentro do prazo, se a organização for reativada) e o AGENT que a tenha em mãos não executa: o pacote vazio/suspenso vira recusa terminal no `write_gate`. O código dessa recusa hoje é `organization_expired` (04-T6), que engana; a lista fechada ganhou `organization_suspended` (`contracts::change`, 17 códigos) e o AGENT deve passar a usá-lo (mapeamento do AGENT, dívida da trilha EXE). Os campos `transport`, `telnet_*` e `approved_host_keys` da autorização continuam assinados (informativos; o pacote ativo prevalece em divergência), mas **nada executa com pacote vazio**. O Administrador global pode cancelar `authorized`/`prepared` (T5). Prova: `a_suspended_organization_fails_closed_end_to_end` (nada entregue, autorização `issued`, e entregue de novo ao reativar).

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

`tests/write_authorizations.rs` e `write_gate_e2e.rs`: tetos (no limite e acima, SERVER e banco), vencida, não iniciada (`not_before`), replay, adulterada (1 byte), rótulo trocado (**um `WriteAuthorizationBody` íntegro e válido, assinado com o rótulo do pacote**, não um corpo qualquer: um corpo de pacote falharia na decodificação e esconderia a mutação), chave revogada, tempo não confiável e recuperação, organização suspensa (nada entregue; o AGENT com pacote vazio recusa), offline negado por padrão, offline habilitado + autorizado (controle positivo), reconciliação (`late_unverified`), isolamento entre duas organizações e dois AGENTs, matriz. **Mutações:** teto no banco; uso único; `time_untrusted` tratado como confiável **ou como recusa terminal**; gate lendo o estado da organização (em vez da janela aceita); autorização de automação sem checar o vínculo de `authorized_by`; grant exigido de novo do administrador da organização (contra DEC-130 #2); `offline_ok` emitido com a organização desligada; rótulo de domínio igual ao do pacote (**o teste que a mata assina um corpo `WriteAuthorizationBody` válido com o rótulo do pacote e exige `refused`; sem isso a mutação sobrevive**); reemissão com o mesmo prazo ampliada.

### Dependências e riscos

Depende de T5 (mudança), T6 (executor), 02-T13/T14 (pacote, tempo comprovado). Risco: sem motor de regras no AGENT (DEC-130 #1) a "correção automática offline" não é autônoma na v1; revogação durante isolamento só é conhecida na reconexão (limitada pela validade, ARQUITETURA); valores de teto são provisórios.


## Implementação e prova (04-T7, Pleno)

Estado: o **lado do SERVER** está implementado e provado contra o banco descartável, a API real e o despacho real de um AGENT (poll, `JobStart`, `JobFinish`). O AGENT (04-T6, trilha EXE2) **não foi tocado**; nenhum teste aqui põe um `write_gate` de verdade para verificar um envelope emitido pelo SERVER (ver "Não provado"). Nenhum equipamento. **A revisão do Sênior (obrigatória: autorização, escrita, assinatura, RLS) ainda não foi feita.** Em produção nada é emitido enquanto `AppState::with_write_signer` não for ligado em `main.rs` (Gerente) e `changes::Writable` seguir `nothing_is_writable`.

### O que entrou, por arquivo

| Arquivo | Conteúdo |
|---|---|
| `Tarantula-SERVER/migrations/0250_write_authorizations.sql` | `write_policy` (uma linha por organização: `offline_write_enabled` padrão **false** e os tetos por tipo; `NULL` = padrão provisório, `0` = sem escrita offline, 15 min a 7 dias por `CHECK`), `write_ceiling_seconds` (teto em vigor), `write_authorizations` (o que foi emitido, sem *hash*, assinatura nem comando; conteúdo congelado; `issued → used \| revoked`), `write_authorization_reports` (anexo, imutável), gatilho de `INSERT` que recusa fora do escopo/janela/teto e escrita offline desligada **também para o dono**, gatilhos de revogação (mudança cancelada/pedido de cancelamento/falha; AGENT e vínculo revogados), política de auditoria do sistema, rotinas `SECURITY DEFINER` (`search_path` fixo, `PTA20`, `REVOKE ... FROM PUBLIC`): `write_authorization_facts`, `write_authorization_issue`, `write_authorization_report`. |
| `Tarantula-SERVER/src/write_authorizations.rs` | `WriteSigner` (a chave **que já assina o pacote**, rótulo de domínio próprio; nenhuma chave nova), `issue` (monta o corpo, assina, grava; audita `write_authorization.issued`), `reconcile_report` (confere `authorization_id` e AGENT do relatório; `late_unverified`; auditoria e *outbox*), `audit_revoked`. |
| `Tarantula-SERVER/src/write_authorizations_api.rs` | `GET\|PUT write-policy`, `GET write-authorizations[/{id}]`, `POST write-authorizations/{id}/revoke`. |
| `Tarantula-SERVER/src/changes.rs`, `changes_api.rs` (edições cirúrgicas) | `confirm` toma a janela do teto da organização (`window_seconds` agora lê o banco); `post_confirm` emite a autorização na transação do aceite; `offline_write_enabled` exige política ligada **e** teto > 0; `cancel` audita a revogação; `finish_job` confere a autorização do relatório; ajudantes de `changes_api` ficaram `pub(crate)` para a nova API reaproveitá-los (sem duplicar `reauthenticate`, `begin`, `finish`). |
| `Tarantula-SERVER/crates/contracts/src/write_authorization_codec.rs` (novo), `change.rs` | O codec do envelope (o SERVER não tem `prost` próprio: no molde de `operation_package::codec`; **não** toquei `write_authorization.rs`, da trilha EXE2). `REFUSAL_CODES` ganhou `unreachable` (16 códigos). |
| `http.rs`, `lib.rs`, `audit_read.rs`, `protocol/admin.openapi.yaml`, `tests/authorization_matrix.rs`, `tests/fixtures/migrations.sha256` | Aditivos: `AppState::with_write_signer`, as rotas, 3 chaves de detalhe de auditoria (`action_type`, `authorization_id`, `offline_write_enabled`), 5 operações no OpenAPI (`openapi_lint`: **0 violações**), 2 linhas na matriz (`GET write-authorizations` = `change.read`, `GET write-policy` = `write_policy.manage`), a linha do manifesto. |
| `Tarantula-SERVER/tests/write_authorizations.rs` | 13 provas (abaixo). |

### O que a implementação decidiu diferente do rascunho (o Gerente confirma)

1. **Uma só tabela de política (`write_policy`) com os tetos como colunas** e uma só rota `GET|PUT write-policy` (uma revisão, um `If-Match`), em vez de `write_policy` + `write_ceilings` e `write-ceilings`: o pedido da trilha pôs os tetos dentro de `write_policy` e mandou reaproveitar o que a 04-T5 já fez. `change-settings` (TOTP da confirmação) **não** mudou. Ligar a escrita offline exige TOTP (trava de `reauth_throttles`); desligar não; (**revisão M1:** elevar um teto em vigor com a escrita ligada também exige TOTP).
2. **A autorização é emitida no `confirm`, não na passagem a `prepared`:** é o aceite (DEC-071); a janela da autorização **é** `authorized_until` (T5: "mínimo entre o fim do grant e o prazo da autorização"), então `valid_until == authorized_until` e o job só sai com ela. Se a coleta de *snapshot* depois mostrar outra base, a mudança falha e o gatilho **revoga** a autorização. `changes::confirm` segue sem conhecer o assinante (testes da 04-T5 intactos): quem emite é `post_confirm`, na mesma transação; falha de emissão desfaz o aceite.
3. **Sem assinante, nada é emitido e o job nunca sai** (falha fechada); o `AppState` de produção ainda não o tem (fiação do Gerente: `with_write_signer(Arc::new(WriteSigner::new(PackageSigner::from_seed(seed))))` ao lado de `OperationPackages`).
4. **`delivered` e `expired` não são estados gravados:** `issued → used | revoked`; `expired` é derivado (`valid_until` passou) e aparece assim na API e em `state_at_arrival`. Não há auditoria `write_authorization.expired` (nada o grava); o relatório de uma autorização vencida **não a marca `used`** (nada de `expired → used`).
5. **Suspender organização ou usuário NÃO revoga a autorização, mas a organização suspensa não recebe o job** (falha fechada, ver o parágrafo "Organização suspensa" e a revisão M3; DEC-071 não vale para escrita em equipamento); revogam: cancelar a mudança (ou pedir o cancelamento), a mudança falhar, AGENT ou vínculo revogados. O pedido da trilha listava "suspensão"; li como "nada muda com ela" (teste: organização suspensa mantém a autorização `issued`).
6. **O AGENT é nomeado na emissão:** o que serve o ativo (agenda ativa de identidade e vínculo ativos). Nenhum ⇒ `409 asset_not_served`; mais de um ⇒ `409 asset_agent_ambiguous`; o banco confere de novo (e segura a linha do AGENT até o *commit*: uma revogação em corrida espera e revoga a autorização com o resto). **Só esse AGENT** pode relatar contra ela.
7. **`approved_host_keys` ≤ 4:** acima disso a emissão é recusada (`409 host_keys_over_limit`), nunca cortada em silêncio.
8. **Revogar é cancelar a mudança que a carrega** (`POST write-authorizations/{id}/revoke` chama `changes::cancel`; o banco revoga com a mudança): mudança ainda não entregue ⇒ `cancelled`; entregue ⇒ só **pedido** de cancelamento (o `JobStart` é recusado: `CancelRequested`) e fecha com a recusa do AGENT; `started` ⇒ `409 change_in_progress`; autorização já `used`/`revoked` ⇒ `409 authorization_final`.
9. **Fora desta entrega (não estava na lista da trilha):** `automation_authorizations`/`automation_enabled`/`owner_inactive` (P-47, DEC-130 #2): a emissão cobre `manual` e `approval` (quem confirma, com grant). `origin = automatic` nunca é emitida (o banco da 04-T5 recusa `authorization_kind = automation`). O pacote com `organization_state` e `offline_write_enabled`, o canal de revogação no pacote e a leitura de `approved_host_keys` no *gate* são do AGENT/pacote.
10. **`unreachable`:** só na lista do contrato (`contracts::change`, com teste em `parse_report`). `refusal_of` é do AGENT (`change_executor.rs`): mapear `connect_refused`/`step_timeout`/`transport_closed` para `unreachable` (hoje `precondition_failed`) e acrescentá-los ao teste `a_failure_before_any_write_is_reported_...` fica com a trilha EXE2.

### O que foi provado (`TARANTULA_TEST_REQUIRE_DB=1`, banco descartável; `tests/write_authorizations.rs`, 13)

- **Assina o que o AGENT verifica** (`the_confirmation_signs_what_the_agent_verifies_...`): a assinatura confere com a chave e o rótulo da autorização e **não** confere com o rótulo do pacote sobre os mesmos bytes; organização, AGENT, ativo, mudança, tentativa 1, modelo, `action_digest` dos comandos que o modelo renderiza, `trigger`, origem/quem/tipo, `offline_ok = false`, transporte, janela (`valid_until == authorized_until`, `not_before == issued_at`, ≤ 15 min), *hash* da base igual ao da versão da prévia; o job sai **só** com o envelope emitido; o *hash* da base e o *digest* estão **nos bytes assinados** (controle) e **em nenhum outro lugar** (varredura de linhas, auditoria, *outbox*, eventos e respostas, com plantio).
- **Emissão recusada ⇒ nada aceito** (`a_confirmation_that_cannot_be_authorized_accepts_nothing`): ativo sem AGENT e com dois AGENTs recusados (a mudança segue `requested`); com um só, aceita (controle). Sem assinante, nada é emitido e o job não sai.
- **Política e tetos** (`offline_writing_is_off_by_default_...`): padrão desligado e tetos provisórios; leitor/operador `403`, estranho `404`, sem sessão `401`; tetos fora de 0 ou 900–604800 `400`; `If-Match` velho `412`; ligar sem código/com código errado `403` e nada gravado, com o certo `200`; a confirmação offline recusada antes e aceita depois, com janela exatamente igual ao teto (30 min); baixar o teto não encurta o emitido; teto 0 recusa o offline do tipo e a mesma mudança confirma online (controle); desligar não pede código; auditoria por nome de campo.
- **O banco recusa o que a política recusa, até o dono** (`the_database_refuses_what_the_policy_refuses_...`): online acima de 900 s, fora da janela aceita, escopo (`offline_ok` trocado), offline com a política desligada, acima do teto (no limite passa, um segundo a mais não), teto 0, teto acima de 7 dias ou abaixo de 15 min (`CHECK`); cada recusa tem o irmão que aceita.
- **Nunca reescrita, ampliada ou emitida duas vezes** (`what_was_issued_is_never_rewritten_...`): segunda emissão `already_issued` com os mesmos bytes e prazo; segunda linha à mão = violação de unicidade; `UPDATE` de conteúdo, `DELETE`, `TRUNCATE ... CASCADE` e reescrita dos bytes em `changes` recusados ao dono; o runtime não tem `UPDATE`.
- **Revogação** (`cancelling_the_change_revokes_...`, `an_agent_or_a_binding_that_is_revoked_...`): cancelar sem entrega revoga (auditado em nome de quem cancelou) e a de outra mudança segue `issued` (controle); com entrega, o administrador revoga pela rota (operador/leitor `403`, estranho `404`, sem `If-Match` `428`, velho `412`, id inválido `404`), o pedido fica `requested`, o `JobStart` dá `CancelRequested`, a recusa do AGENT fecha em `cancelled` e o relatório fica registrado com `state_at_arrival = revoked`; revogar de novo `409 authorization_final`; vínculo revogado revoga as emitidas; organização suspensa não revoga.
- **O relatório** (`the_report_must_name_...`, `only_the_agent_the_authorization_names_...`, `a_report_after_the_authorization_expired_...`): outro `authorization_id` (inclusive zeros num `applied`) ⇒ `Rejected` e nada fecha; o certo ⇒ `used`, repetição registra uma vez; recusa com zeros aceita, não registrada, e a autorização nunca usada é revogada com a mudança; outro AGENT da organização com o envelope em mãos ⇒ `Rejected`; vencida e **sem tempo confiável** ⇒ aceita, `late_unverified`, auditoria `write_authorization.late_unverified` e evento no *outbox* (alerta da T8); a mesma defasagem **com** tempo confiável ⇒ registrada e `reconciled`, sem a marca; ainda válida ⇒ `used`; recusa nunca é defasagem; o estado final não é reaberto (`expired` não vira `used`).
- **Isolamento e matriz** (`an_authorization_is_not_seen_from_another_organization_...`, `authorization_matrix`): outra organização `404` em todas as rotas e pelo caminho dela; leitor/operador/administrador leem (`change.read`); filtros, página e `400`; matriz de 7 papéis × 6 condições para `GET write-authorizations` e `GET write-policy`.
- **Contratos:** `cargo test -p tarantula-contracts` (`change::` com `unreachable`, `write_authorization_codec`); `tests/migrations_checksums.rs`.

### Mutações (8; cada uma quebrada, `server/write_authorizations` rodada, restaurada e conferida por hash)

| # | Mutação (proteção quebrada) | Resultado | Teste que a matou |
|---|---|---|---|
| M1 | gatilho de `INSERT`: acima do teto offline deixa de ser recusado | morta | `the_database_refuses_what_the_policy_refuses_...` |
| M2 | gatilho: offline com a política desligada/teto 0 deixa de ser recusado | morta | idem |
| M3 | relatório: o `authorization_id` não é conferido | morta | `the_report_must_name_the_authorization_that_was_issued` |
| M4 | relatório: o AGENT não é conferido | morta | `only_the_agent_the_authorization_names_can_report_against_it` |
| M5 | gatilho que revoga com a mudança cancelada/falha removido | morta | `cancelling_the_change_revokes_what_was_never_used_...` |
| M6 | `changes_api::offline_write_enabled` sempre verdadeiro | morta (pelo teto 0: o caso "padrão desligado" também é recusado pelo gatilho, duas camadas) | `offline_writing_is_off_by_default_...` |
| M7 | `late_unverified` ignora a prova de tempo (`trusted`) | morta | `a_report_after_the_authorization_expired_...` |
| M8 | assinatura com o rótulo de domínio do **pacote** | morta | `the_confirmation_signs_what_the_agent_verifies_...` e a de política |

**Sobreviventes:** nenhum dos 8. **Não mutados (limite de 8; cobertos com controle positivo):** a unicidade `(mudança, tentativa)`, a checagem `already_issued` da rotina e a trava de escrita-única de `changes.write_authorization` (três camadas para "emitida uma vez": a prova é o teste que as atinge uma a uma por SQL), a conferência do AGENT ativo na emissão (`an_authorization_is_not_issued_to_an_agent_that_is_no_longer_active`), o gatilho de vínculo revogado, a janela (`valid_until ≤ authorized_until`).

### Não provado e dívidas (o Gerente decide)

1. **Interoperação SERVER × AGENT:** nenhum teste faz o `WriteVerifier`/`decide` do AGENT verificar um envelope emitido pelo SERVER, nem compara o `action_digest` do SERVER (`render_commands`) com o que o AGENT renderiza (`render_action_command`). A primeira prova da integração E2E (T15) deve cobrir as duas.
2. **Fiação em `main.rs`** (`with_write_signer`) e a regra `Writable` seguem do Gerente; sem elas produção não emite.
3. **Automação (P-47, DEC-130 #2):** `automation_authorizations`, `automation_enabled`, a guarda de revisões, o disparo e `owner_inactive` não foram feitos (fora da lista da trilha); sem eles a "correção automática" segue desligada.
4. **Do AGENT/pacote (04-T6, EXE2):** `organization_state` e `offline_write_enabled` no pacote, canal de `revoked` (hoje só o `JobStart` leva a revogação ao AGENT conectado; offline só a validade limita), `approved_host_keys` lido pelo *gate*, `refusal_of` → `unreachable`.
5. **Alerta `change_offline_unverified`:** o SERVER anuncia `write_authorization.late_unverified` (ids e códigos) no *outbox*; o consumidor e o tipo do alerta são da T8.
6. A **janela online de 15 min** repetida (gatilho e `change::ONLINE_WINDOW_SECONDS`).
7. **A janela da autorização conta desde o aceite:** coleta de *snapshot* lenta consome a janela (online, 15 min).
8. Ativo com mais de 4 chaves de host aprovadas não escreve (`409 host_keys_over_limit`) até revogar as que não se usam.
9. Valores provisórios (DEC-130 #3), nenhuma capacidade medida (DEC-015); a listagem `write-authorizations` só tem o índice por organização e data (medir antes de afirmar volume).

### Executado (11/11/2026; `CARGO_TARGET_DIR=C:/tarantula-target-e3b`, banco descartável do `tools/verificar.py`)

- `python -X utf8 tools/verificar.py run --afetados`: `RESUMO: VERDE COM RESSALVAS | passou 1692, falhou 0, ignorado 3 | puladas 2 em 2 suíte(s) | impedidas 0 | 951s` (`fmt` e `clippy(agent,contracts,server)` limpos; `server/lib` 247; `server/compartilhado(82)` `passou 958 falhou 0 ignorado 2`, com `write_authorizations` 13; `contracts/lib` 75; `agent/lib` 202; `agent/compartilhado(12)` 73; puladas as de outra área: `server/lib` sem `TARANTULA_TEST_SMALL_VOLUME` e `agent/schedule_e2e` sem mudança de fuso nos próximos 40 dias).
- Uma execução anterior da mesma seleção (antes do `REVOKE` dos gatilhos) falhou **três**: `recovery_material::no_security_definer_routine_is_executable_by_public...` (achado real: as três funções de gatilho `SECURITY DEFINER` estavam executáveis por `PUBLIC`; corrigido na própria 0250, ainda não integrada), e duas instabilidades **sem relação com esta trilha**: `agent_logs::the_server_sanitizes_again_...` (`40P01 deadlock detected` entre testes da própria suíte) e `retention::a_deleted_asset_with_many_records_is_cleaned_in_bounded_steps` (a mesma instabilidade por carga já registrada na 04-T5). As duas passaram na repetição e isoladas (`--suites server/write_authorizations,server/authorization_matrix,server/recovery_material,server/agent_logs,server/retention,...`: `passou 189, falhou 0`).
- `cargo fmt --all -- --check`: limpo. `cargo clippy --workspace --all-targets --offline -- -D warnings`: sem avisos. `tools/openapi_lint.py`: `151 caminhos, 214 operações, 20 regras; 0 violação(ões)`.
- **Não executado:** a prova SERVER × AGENT com um `write_gate` de verdade, qualquer sessão gRPC real de `change.apply`, E3 com persona de escrita (T15), equipamento real (proibido), teste de corrida da revogação do AGENT concorrente à emissão (a conferência existe e é provada por estado, não por intercalação).


### Revisão do Sênior (migração 0251)

Veredito do Sênior: **aprovado com ressalvas**. As correções entraram na migração **0251** (a 0250 é imutável), em `write_authorizations_api.rs`, `changes.rs`, `dispatch.rs`, `contracts::change`, nos testes (`tests/write_authorizations.rs`, 20 provas; `tests/changes_support/mod.rs`; `Tarantula-AGENT/tests/write_e2e.rs` e `jobs_e2e.rs`) e no OpenAPI. Cada item abaixo tem o teste e o controle positivo no mesmo cenário.

| Item | O que mudou | Prova |
|---|---|---|
| **M1** TOTP ao elevar teto | O PUT de `write-policy` exige código novo para **ligar** a escrita offline e, com ela ligada (ou sendo ligada), sempre que algum teto **em vigor** aumenta, comparando antes e depois (o padrão conta como o que está em vigor; `0` → mais é aumento). Baixar, manter ou desligar não pede. `ceilings` é **obrigatório** no corpo (sem `serde(default)`: um corpo sem ele nunca zera os tetos) e consta como `required` no OpenAPI. | `offline_writing_is_off_by_default_and_the_ceiling_is_the_administrators`: 0 → 3600 sem código `403` e nada muda, com código `200`; baixar `200`; voltar a "padrão" (acima do que vale) `403`; corpo sem `ceilings` `400` sem mudar nada. |
| **M2** desligar a escrita offline | O gatilho `write_policy_switched_off` **revoga** (`revoked_code = offline_disabled`) as autorizações `offline_ok` emitidas cujo job ainda não foi entregue (job `accepted` ou ainda inexistente); `dispatch_candidates` deixa de entregar `offline_ok` com a política desligada. **O que já foi entregue ao AGENT só é limitado pela validade** (não há canal para retomá-lo): o AGENT pode ainda iniciar/executar. Baixar teto continua não encurtando o emitido. | `turning_offline_writing_off_revokes_what_was_not_delivered_and_stops_the_dispatch` (A entregue segue `issued` e inicia; B offline não entregue revogada e não sai; C online intacta e sai); `the_dispatch_alone_does_not_hand_out_an_offline_change_while_the_policy_is_off` (a camada do despacho isolada, com o gatilho desligado na transação; controle: ligada, sai). |
| **M3** organização suspensa | Falha fechada de ponta a ponta: não entrega, a autorização não é revogada por isso, o AGENT não executa. O texto do contrato foi corrigido (a DEC-071 não vale para escrita em equipamento). A lista fechada ganhou `organization_suspended` (17 códigos) para o AGENT trocar o `organization_expired` enganoso: **o mapeamento no AGENT não foi feito** (fora desta trilha), dívida. | `a_suspended_organization_fails_closed_end_to_end` (nada entregue, job `accepted`, autorização `issued`; reativada, sai). `contracts::change` (teste de `parse_report`). |
| **M4** o AGENT nomeado | `dispatch_candidates` (ramo `change.apply`) exige autorização **emitida e em nome do AGENT que chama**; `mark_started`/`dispatch::start` conferem o mesmo e respondem `CancelRequested` (o AGENT recusa); gatilho novo no banco: `prepared → started` exige autorização emitida. | `a_change_job_goes_only_to_the_agent_its_authorization_names_and_only_while_it_is_issued`: o ativo muda de AGENT entre o `confirm` e o `prepared`, o outro não recebe o envelope (controle: o nomeado, voltando a servir, recebe); revogação direta chega no `JobStart` como `CancelRequested`; `UPDATE` à mão para `started` sem autorização emitida é recusado; com a emitida, inicia. |
| **L1** | `write_authorization_report` recusa sessão com pessoa (`42501`); `write_authorization_issue` só para quem confirmou (`current_user_id() = authorized_by`). | `the_report_routine_is_the_systems_...`, `only_the_person_who_confirmed_issues_the_authorization` (o administrador `scope`; quem confirmou aceita). |
| **L2** | Relatório de trabalho sem autorização registrada é `mismatch`; recusa sem efeito segue `none`. | `the_report_routine_is_the_systems_...` (os dois casos). |
| **L3** | `FOR SHARE` da linha de `write_policy` no gatilho do `INSERT`: um desligamento concorrente espera o *commit* e revoga o que foi emitido. | `a_switch_off_that_races_an_issuance_waits_for_it_and_revokes_what_it_issued` (transação de emissão aberta segurando; o desligamento não termina antes; depois do *commit* a autorização está revogada). |
| **L4** | Primeiro `PUT` concorrente: `INSERT ... ON CONFLICT DO NOTHING` e `412` em vez de `503`. | `the_first_write_policy_of_two_writers_is_a_412_not_a_503` (outro escritor com a linha não confirmada; o PUT espera e dá `412`). |
| **L5** | `post_confirm` lê `state.now()` uma vez (a janela do aceite e o `issued_at` são o mesmo instante). | revisão de código; o teste de janela (`valid_until == authorized_until`) segue verde. |
| **L6** | Dívida registrada: um relatório `applied` de uma autorização **revogada depois do início** é aceito e registrado (`state_at_arrival = revoked`), sem marca própria de "aplicada após revogação". | `a_revocation_and_the_start_race_either_way_...` (E2E) mostra o registro. |

**Fixtures:** `authorize_write` (04-T5) e `authorize_change` (04-T6) passaram a gravar também a **linha** da autorização (id determinístico por mudança; mudança offline liga a política): sem a linha o despacho, o início e o relatório (L2) recusam, que é o comportamento novo.

**Prova E2E com o SERVER real (8a–c do Sênior; AGENT):**

- (a) `jobs_e2e::the_authorization_the_server_issues_runs_through_the_real_session_and_the_agent_takes_it`: o envelope vem de `write_authorizations::issue` (não de fixture; versão-base gravada com o *hash* que o AGENT calcula), passa por `dispatch.rs` e pelo gRPC mTLS real, é aceito por `WriteVerifier::verify` + `decide` do AGENT, executa (4 escritas, `applied`), o relatório leva o id emitido e o SERVER o toma (`used`, relatório `applied/issued`); parâmetros inteiro e texto com `{}` viajam por `jobs.payload` e `JobAssignment.change_steps`. `write_e2e.rs` (puro): o *digest* que o SERVER assina (`render_commands` + `action_digest`) é igual ao `Plan::digest` do AGENT para inteiro, enum, booleano e texto com `{}` (inclusive um valor `{{vlan}}` que nunca é reexpandido), e os dois recusam os mesmos valores. **`dispatch.rs`: os parâmetros de passo chegam sempre como texto** (`changes::Step.params` é `BTreeMap<String,String>`, gravado e relido assim), então o descarte de valores não textuais de `change_assignment` não atinge o caminho real; não corrigi (nenhum defeito observado). **Divergência (SERVER mais estrito, sem efeito no *digest*):** o SERVER exige valor para **todo** parâmetro declarado, o AGENT só para os que os comandos usam; um modelo com parâmetro declarado e não usado só se emite com o valor presente (o teste usa `text`).
- (b) `a_refusal_of_the_agent_is_taken_by_the_server_with_the_id_and_with_zeros`: equipamento mudado depois da prévia ⇒ o AGENT recusa uma autorização que verificou (`precondition_failed`, **com o id**); autorização assinada por outra chave ⇒ recusa `not_authorized` **com zeros**; o SERVER toma as duas, fecha mudança e job e registra só a primeira.
- (c) `a_revocation_and_the_start_race_either_way_...`: revogada entre o poll e o `JobStart` ⇒ `CancelRequested`, o AGENT recusa (`revoked`), nenhum soquete, nenhuma escrita; revogada **depois** do início ⇒ a escrita corre e o relatório é tomado e registrado contra a autorização revogada (L6).

**Mutações novas (8; cada uma quebrada, `server/write_authorizations` rodada, restaurada e conferida por hash):**

| # | Mutação | Resultado | Teste que a matou |
|---|---|---|---|
| N1 | PUT: crescimento de teto não pede TOTP | morta | `offline_writing_is_off_by_default_...` |
| N2 | PUT: `ceilings` volta a ser opcional (zera) | morta | idem |
| N3 | gatilho `write_policy_switched_off` removido | morta | `turning_offline_writing_off_...`, `a_switch_off_that_races_...` |
| N4 | `dispatch_candidates` sem o AGENT da autorização | morta | `a_change_job_goes_only_to_the_agent_...` |
| N5 | `dispatch_candidates` sem a política offline | morta | `the_dispatch_alone_does_not_hand_out_...` |
| N6 | `mark_started` sem a autorização emitida em nome do AGENT | **sobrevive (redundância deliberada)** | a recusa de autorização não emitida é também do gatilho do banco (`changes_started_needs_authorization`) e a do AGENT errado, da posse do *lease* (`jobs::start`): o job só é entregue ao nomeado, então a cláusula do Rust não tem caso alcançável sem quebrar as outras duas |
| N7 | L2: trabalho sem autorização registrada deixa de ser `mismatch` | morta | `the_report_routine_is_the_systems_...` |
| N8 | L3: sem `FOR SHARE` na política | morta | `a_switch_off_that_races_...` |

Mutações da 0250 (M1–M8 da primeira entrega) seguem mortas; as suítes da 04-T5 (`changes`, `changes_guard`, `changes_review`) passam com os fixtures novos.

**Dívidas novas:** (1) o AGENT deve usar `organization_suspended` (M3) e `unreachable`; (2) marca de "aplicada após revogação" (L6); (3) a mudança com autorização revogada por M2 fica `prepared` até a janela acabar (`authorization_expired`), sem cancelamento automático; (4) a fiação `with_write_signer` em `main.rs` e `Writable` seguem do Gerente depois desta prova; (5) as provas E2E novas estão em `jobs_e2e.rs` (o *harness* do SERVER real é privado desse arquivo; duplicá-lo em outro seria copiar ~1000 linhas) e `write_e2e.rs` (puro).

**Executado (11/11/2026, `CARGO_TARGET_DIR=C:/tarantula-target-e3b`):** `python -X utf8 tools/verificar.py run --afetados --recompilar`: `RESUMO: FALHOU | passou 1714, falhou 1, ignorado 3 | puladas 5 em 3 suíte(s) | impedidas 0 | 1024s`; a única falha é `server/agent_logs::the_server_sanitizes_again_...` (`40P01 deadlock detected` entre testes da própria suíte, a instabilidade já registrada, sem relação com esta trilha), e a mesma suíte passa isolada (`--suites server/agent_logs,server/write_authorizations,server/changes`: `passou 53, falhou 0`). Puladas: `server/lib` (volume), `agent/schedule_e2e` (fuso) e 3 testes de `agent/jobs_e2e` que exigem o laboratório (`TARANTULA_LAB_SIM_RUNTIME` ausente). Uma primeira execução da mesma seleção deu `E0786 invalid metadata files` ao compilar `tarantula_server` (artefato corrompido pela execução interrompida; `--recompilar` resolveu). `openapi_lint`: 0 violações; `cargo fmt --check` limpo. **Não provado:** o AGENT usando `organization_suspended`/`unreachable`; E2E de organização suspensa com o AGENT (o `write_gate` cobre cada `Suspension`, 04-T6); capacidade.

### Dívidas do AGENT e N6 (trilha EXE3)

- **`unreachable` (dívida 1, parte):** feito no AGENT (`refusal_of`, 04-T6 "Dívidas pequenas do AGENT (EXE3)", item 2): equipamento que não responde ou sessão que cai antes de qualquer escrita é `refused(unreachable)`; a tabela de códigos e o teste de ponta a ponta (Telnet, porta fechada) estão lá.
- **`organization_suspended` (dívida 1, parte): NÃO feito, e o motivo corrige a premissa do M3.** O `Suspension::OrganizationSuspended` do AGENT é a política `organization` da DEC-026 (um item do pacote venceu), cujo código correto é `organization_expired`; não é a suspensão feita pelo SERVER. O AGENT não tem fonte local dessa suspensão (o `JobStart` não a lê, o pacote não traz `organization_state`). Falta levá-la ao AGENT (campo no pacote ou resposta do SERVER, desenho da T7); só então o AGENT pode mapear `organization_suspended`, em `write_gate::decide`. Enquanto isso o SERVER já cobre a suspensão de ponta a ponta no seu lado (não entrega, `a_suspended_organization_fails_closed_end_to_end`); a escrita offline com `offline_ok` numa organização suspensa só é limitada pela validade, como em M2.
- **N6 resolvida (não é mais "sobrevive"):** `mark_started` recusa o início sem autorização emitida em nome do AGENT, e o **banco recusa sozinho** o que não é `issued`. Teste de integração com o SERVER real e o banco descartável: `write_authorizations::the_database_alone_refuses_a_start_for_every_authorization_that_is_not_issued` (para autorização `revoked` e `used`: o `UPDATE changes SET state='started'` como dono do esquema, sem uma linha de código do SERVER no meio, é recusado pelo gatilho `changes_started_needs_authorization` com `42501`; pelo SERVER, o mesmo caso é `CancelRequested` e a mudança continua `prepared`; controle: com a autorização emitida, o início é aceito e a mudança vira `started`). O gatilho **não** confere o AGENT (ele não vê a sessão): o AGENT errado é parado antes, pelo *lease* (`jobs::start`) e porque `dispatch_candidates` só entrega ao nomeado; a cláusula `agent_instance_id` de `mark_started` não tem caso alcançável que as duas outras camadas deixem passar. É redundância deliberada e deixa de ser dúvida: a mutação N6 continua sem teste que a mate por esse motivo, e isso é o esperado.
