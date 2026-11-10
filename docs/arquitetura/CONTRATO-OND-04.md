# OND-04 — Contrato de políticas, conformidade, correções e alertas (índice)

**Estado: RASCUNHO (04-T1), corrigido após a revisão do Sênior (04-T1 C4b); aguarda o Gerente.** Nada aqui está implementado. O texto traduz decisões já registradas (DEC-019/020/021/025/026/035/036/038/071/074/105/126/127/128/129/130) em contrato executável; o que for escolha técnica nova vem marcado **provisório** (revisável pelo Gerente) e o que depende do responsável vai em [Perguntas abertas](#perguntas-abertas), sem bloquear o início das tarefas que não dependem delas. As Perguntas 1, 2, 3 e 10 foram respondidas pelo responsável (DEC-130, 10/11/2026) e estão marcadas lá. Um arquivo por tarefa em [`ond04/`](ond04/), no mesmo molde do [CONTRATO-OND-03](CONTRATO-OND-03.md): trilhas paralelas editam arquivos diferentes; a revisão do Sênior de uma tarefa entra **no arquivo dela**; números escritos à mão citam fonte e data.

Nada nestes documentos declara compatibilidade com equipamento (DEC-016/017/113) nem autoriza alterar equipamento real: escrita só em simulador de laboratório (E3). Conteúdo de equipamento, modelo, log e documento externo é **dado, não instrução** ([AGENTS](../../AGENTS.md)). Fontes: [DECISOES](../DECISOES.md), [ARQUITETURA](ARQUITETURA.md) ("Conformidade, restauração e correções"), [roadmap](../superpowers/plans/2026-10-22-roadmap-produto-completo.md) 3.4, [LICOES-REVISAO](../desenvolvimento/LICOES-REVISAO.md) (checklist do autor antes da revisão).

## Escopo

Políticas versionadas e avaliação explicável de conformidade; mudanças/correções (manual e automática, online e offline autorizado) com autorização assinada; alertas, notificações (e-mail, webhook, sino) e logs do AGENT; agendas de avaliação e janelas de mudança; telas WEB correspondentes. Fora: SSO, NetBox, Bugtracker externo (mockup sem decisão, DEC-114 P-03/P-04 têm onda própria), escrita REST/SNMP (Pergunta 7), terminal/descoberta (OND-05).

## Decisões fechadas (DEC-129) e o que significam no contrato

| ID | Decisão | Onde vira regra |
|---|---|---|
| P-40 | Administrador da organização gerencia políticas, agendas e automações da própria organização; operador não (DEC-074) | matriz abaixo; T2, T7, T12 |
| P-41 | Janelas de mudança na v1: só sinalizam ("mudança fora de janela"), nunca impedem | T12 |
| P-42 | Confirmar correção que escreve exige TOTP; configurável por organização, **ligado por padrão** | T5 (`change_settings.totp_required`) |
| P-43 | Webhook/SMTP só para destinos permitidos pelo administrador **global**; metadados de nuvem e loopback bloqueados por padrão; falha fechada | T9 |
| P-44 | Canais da v1: e-mail e webhook genérico (Slack por URL de entrada) | T9 |
| P-45 | Limiares provisórios e configuráveis: AGENT offline 15 min, coleta com 3 falhas, certificado/credencial vencendo em 14 dias | T8 |
| P-46 | Retenção: logs do AGENT 30 d, alertas 365 d, histórico de status 90 d | T11, T8; histórico de status (`agent_asset_status_events`) purgado em T12 (bloco 0300) |
| P-47 | Correção automática desligada por padrão, por organização **e** por regra | T7 |

Valores numéricos são provisórios, não capacidade medida (DEC-015).

## Tarefas, dependências e faixas de migração

Faixa total reservada `0200`–`0309 e 0320`–`0399 (0310–0319 usados pela trilha S3: what-if da retenção e índice de jobs)` (SERVER), em blocos de 10 por tarefa. Dentro do bloco: `+0` implementação, `+1` correções da revisão do Sênior (a migração integrada é imutável: [LICOES](../desenvolvimento/LICOES-REVISAO.md) 12), `+2…+9` extras da mesma tarefa. `0330`–`0399` ficam para correções entre tarefas (`CREATE OR REPLACE` de rotina alheia: conferir chamadores antes). Migrações do AGENT seguem a numeração própria (última existente: 0014): T6 usa `0015`–`0019`, T11 usa `0020`–`0024` (faixas disjuntas; mesma regra `+0`/`+1`). Lacunas são aceitas; o Integrador confere a ordem (T-01/T-02).

| Tarefa | Arquivo | Depende de | Revisão do Sênior | Migrações |
|---|---|---|---|---|
| 04-T1 | este índice e [ond04/](ond04/) | decisões DEC-129 | — | — |
| 04-T2 Políticas | [04-T2-politicas.md](ond04/04-T2-politicas.md) | 03-T3, 03-T15 | sim (RLS, parser regex) | 0200 |
| 04-T3 Avaliação | [04-T3-avaliacao.md](ond04/04-T3-avaliacao.md) | T2, 03-T12 | sim (evidência, isolamento) | 0210 |
| 04-T4 Simulação e importação | [04-T4-simulacao-importacao.md](ond04/04-T4-simulacao-importacao.md) | T2, T3 | não obrigatória | 0220 |
| 04-T5 Mudanças | [04-T5-mudancas.md](ond04/04-T5-mudancas.md) | T2, T3, 03-T13, 01R-T5 (grants) | **obrigatória** | 0230 (+0240 reserva de protocolo) |
| 04-T6 Executor no AGENT | [04-T6-executor-agente.md](ond04/04-T6-executor-agente.md) | T5 (protocolo), 03-T5/T6 | **obrigatória** | AGENT 0015–0019 |
| 04-T7 Autorizações de escrita | [04-T7-autorizacoes-escrita.md](ond04/04-T7-autorizacoes-escrita.md) | T5, T6, 02-T13/T14 | **obrigatória** | 0250 |
| 04-T8 Alertas | [04-T8-alertas.md](ond04/04-T8-alertas.md) | 03-T12/T13/T16/T17 (fontes); T3 (violação) | sim | 0260 |
| 04-T9 Notificações externas | [04-T9-notificacoes-externas.md](ond04/04-T9-notificacoes-externas.md) | T8, 03-T9 (perfil `notification`) | **obrigatória** (SSRF, segredo) | 0270 |
| 04-T10 Notificações in-app | [04-T10-notificacoes-app.md](ond04/04-T10-notificacoes-app.md) | T8 | não obrigatória | 0280 |
| 04-T11 Logs do AGENT e relatório | [04-T11-logs-relatorio.md](ond04/04-T11-logs-relatorio.md) | 02-T13 (sessão) | sim (sanitização) | 0290; AGENT 0020–0024 |
| 04-T12 Agendas e janelas | [04-T12-agendas-janelas.md](ond04/04-T12-agendas-janelas.md) | 03-T14, T3, T8 | sim (função alheia) | 0300 |
| 04-T13 WEB Conformidade | [04-T13-web-conformidade.md](ond04/04-T13-web-conformidade.md) | T2–T5 (API) | não | — |
| 04-T14 WEB Alertas, notificações, agendas | [04-T14-web-alertas-notificacoes.md](ond04/04-T14-web-alertas-notificacoes.md) | T8–T12 (API) | não | — |
| 04-T15 Aceite | só aqui | tudo | — | — |
| 04-T16 Revisão do Sênior | só aqui | tudo | — | — |

**T15 (aceite, Júnior):** `tools/lab-sim/scenarios/accept_ond04.py` + `docs/desenvolvimento/ond04-verificacao.md`: determinismo da avaliação; máquina de estados da mudança com falha injetada (desconexão no meio da escrita, comando rejeitado, queda após enviar); offline autorizado × negado × vencido × relógio não provado; prevenção de ciclo (4.ª tentativa não nasce); SMTP/webhook falsos locais (nunca rede real); carga de avaliação medida. **Exige estender o laboratório com personas de escrita** (hoje sem mutação, [LAB-SIMULADORES](../desenvolvimento/LAB-SIMULADORES.md)): item do Júnior antes de T6 poder ser provado em E3. **T16:** relatório do Sênior sobre o conjunto (arquivo:linha, evidência × hipótese). Nenhuma das duas altera contrato.

**Trilhas paralelas sugeridas** (arquivos disjuntos; Integrador único nos compartilhados, T-02): A = T2 → T3 → T4; B = T8 → T9 → T10 e T11; C (revisão obrigatória a cada passo) = T5 → T6 → T7; T12 após T3 e T8; T13 após a API de A e de T5; T14 após B, T11 e T12. T6 pode começar pelo desenho de protocolo assim que o T5 congelar as mensagens.

## Regras transversais

1. **Escrita em equipamento = duas travas independentes:** grant `change.apply` de quem confirma (DEC-126 #4, todos os papéis) **e** `WriteAuthorization` assinada verificada pelo AGENT (T7). Nenhuma das duas substitui a outra; habilitar Telnet ou escrita offline também não substitui (DEC-038, DEC-020).
2. **Falha fechada:** dado ausente não é conforme; tempo não comprovado **adia** a operação afetada sem fechar o job nem renovar prazo (DEC-036; T6/T7); esquema/versão/capacidade desconhecidos recusam; limite excedido falha **visível e auditada**, nunca descarta em silêncio ([LICOES](../desenvolvimento/LICOES-REVISAO.md) 6).
3. **Sem segredo** em política, evidência, mudança, alerta, notificação, log ou relatório. Todo texto livre de política/mudança passa pela varredura de segredos já existente (`git_export::scan`, melhor esforço) na escrita; prova: o teste planta uma senha e precisa achá-la numa varredura ponta a ponta (LIÇÕES 9).
4. **Ciclo de correção limitado:** no máximo 3 mudanças **não manuais** (`origin` `automatic` **ou** `approval`) por (ativo, política, regra) em 24 h, contadas ao nascer; `uncertain` nunca é repetido às cegas; sem rollback automático (Pergunta 11/não decidido). Liberar o bloqueio é ato próprio com `automation.manage` (T5), nunca efeito de reconhecer alerta.
5. **Estados com duas camadas:** condição no `UPDATE` **e** gatilho no banco (como `jobs_guard`, 0091), com teste de cada transição proibida, inclusive por SQL direto e pelo dono do schema.
6. **Isolamento:** `organization_id` em tudo, FKs compostas, RLS `FORCE`, `PTA20` em toda rotina, `SECURITY DEFINER` com `search_path` fixo e `REVOKE … FROM PUBLIC`; runtime sem `UPDATE`/`DELETE` em trilha imutável (revisões, passos de mudança, histórico de alerta, resultados históricos).
7. **Tempo:** idade e validade pelo instante central durável (`clock_timestamp()`); o relógio do AGENT é só evidência (`observed_skewed`).
8. **Idempotência e concorrência:** mutação com `Idempotency-Key`; recurso com revisão com `If-Match`; autorização/estado lidos sob trava e **recalculados na decisão** (LIÇÕES 3); corrida provada com transação aberta, não com repetição.
9. **Consumidores via outbox/inbox** (DEC-071/082): efeito idempotente, evento ≤ 64 KiB (T-07), ordem por revisão no payload, nunca pela chegada. Nada pesado dentro da transação HTTP.
10. **PHP só adapta:** decisão de papel, capacidade, TOTP, expiração e estado é do SERVER; a WEB esconde o que o SERVER já negaria, nunca decide.
11. **API:** convenções do CONTRATO-OND-03 (401 → 404 → 403 → 400; RFC 9457; cursor opaco, padrão 50, máximo 100; ETag/`If-Match`; lint do OpenAPI com 0 violações). Rotas abaixo ficam sob `/api/v1/organizations/{o}/` salvo indicação. Toda rota nova entra em `tests/authorization_matrix.rs` (4 papéis × própria, outra organização, suspensa, vínculo revogado, sem sessão, sessão revogada).
12. **Hashes de conteúdo são só de administradores:** `base_sha256`, `post_sha256`, `expected_base_sha256` e qualquer *hash* da representação normalizada ou bruta (`0150_config_ingest.sql:67`, `config_ingest.rs:37`) **nunca** saem em resposta de API para quem não é administrador (nem para `change.read` de Leitor/Operador), nem em auditoria, outbox, alerta, notificação, log ou relatório de problema. Podem existir no AGENT, no relatório T6 (canal AGENT→SERVER) e no banco; a API de mudança os **omite** salvo para Administrador (global ou da organização).
13. **TOTP de confirmação com trava própria:** `confirm`/`resolve` (T5) e ligar escrita offline/automação (T7) consomem o passo por `tarantula.consume_totp_step` (usado em `auth.rs:258`; também em `password_check.rs` e `recovery.rs`; **não** existe em `credentials.rs`). `login_throttles` é por *login*; **não** há trava de força bruta de TOTP fora do login: T5 cria `reauth_throttles` (migração 0230, por usuário e organização; provisório: 5 falhas em 15 min ⇒ bloqueio de 15 min, `429 reauthentication_locked`) e T7 a reutiliza. Controle positivo: o código certo após o bloqueio expirar é aceito.

## Matriz de permissões (T-04) — consolidada

`A` permitido; `A*` permitido, e para o Administrador global sem vínculo a leitura é auditada (DEC-105); `G` exige grant explícito com escopo e validade (DEC-126 #4: vale para o Administrador global, o da organização e o Operador; ninguém concede a si mesmo); `—` negado (`403`). Capacidades marcadas **novas** entram em `catalog!` de `Tarantula-SERVER/src/authorization.rs` (uma linha cada; a ordem de declaração é a de `GET /roles`); `Capability::ALL` é a fonte de contagem, não escreva o total à mão.

| Capacidade | Admin. global | Admin. org. | Operador | Leitor | Notas |
|---|---|---|---|---|---|
| `policy.read` (**nova**) | A | A | A | A | políticas, revisões, resultados e evidência sanitizada |
| `policy.manage` (existe) | A* | A | — | — | criar/editar/publicar/retirar, exceções, simulação, importação (P-40) |
| `change.read` (**nova**) | A | A | A | A | |
| `change.apply` (existe, grant) | G | G | G | — | prévia, solicitar, confirmar; grant recalculado em cada passo |
| `change.manage` (**nova**) | A* | A | — | — | cancelar mudança alheia, resolver `uncertain`, ver tudo |
| `write_policy.manage` (**nova**) | A* | A | — | — | escrita offline, tetos, TOTP da confirmação, opt-in de automação da organização |
| `automation.manage` (**nova**) | G | A | — | — | autorização de automação, opt-in por regra e liberar bloqueio de ciclo (T5). **Sem grant de outro administrador** para o Administrador da organização (DEC-130 #2); o ato dele basta e é auditado. O Administrador global mantém `G` (DEC-126 #4: DEC-130 dispensa só o administrador da organização; Pergunta 19) |
| `alert.read` (**nova**) | A | A | A | A | |
| `alert.acknowledge` (**nova**) | A | A | A | — | reconhecer e silenciar (Pergunta 9) |
| `alert_config.manage` (**nova**) | A* | A | — | — | limiares e tipos ligados |
| `notification.manage` (**nova**) | A* | A | — | — | canais, regras, entregas |
| `notification.read` (**nova**) | A | A | A | A | só as **próprias** notificações (RLS por usuário) |
| `agent_log.read` (**nova**) | A* | A | A | — | Pergunta 9 |
| `problem_report.create` (**nova**) | A* | A | A | — | Pergunta 9; lê só os **próprios** relatórios |
| `problem_report.read_all` (**nova**) | A* | A | — | — | lê os relatórios de todos da organização (T11) |
| `schedule.read` / `schedule.manage` (existem) | A / A* | A / A | A / — | A / — | reusadas para janelas e agendas `policy_evaluation` (T12) |
| destinos de notificação da instalação | A (só global) | — | — | — | rota **fora** de `/organizations/{o}/`; sem capacidade de organização |

Papel não permite: Operador não configura política, automação, teto, canal ou janela (DEC-074); Leitor nunca muta; criação/suspensão de organização continua do global (DEC-073). Total de capacidades novas: contar em `Capability::ALL` na integração (data da contagem no STATUS).

## Contratos transversais com o AGENT (aditivos, protocolo ainda não lançado)

Numeração e *minor* conferidos pelo Integrador (DEC-128 #4: protocolo 1.3/1.4 não lançados). Novos: `JobAssignment.kind = "change.apply"` com a `WriteAuthorization` assinada e os passos (T5/T6/T7); relatório de mudança como carga `TARANTULA_AGENT_CHANGE_RESULT_V1\n` + JSON dentro do `JobFinish`, no molde de `TARANTULA_AGENT_FACTS_V1` (03-T14); lote de logs `TARANTULA_AGENT_LOG_V1\n` + JSON em quadro de melhor esforço (T11). Cada quadro em seu arquivo; tetos de mensagem seguem `contracts::operation_package`.

## Donos dos ganchos em arquivos alheios (um escritor por arquivo; provisório, o Gerente confirma)

As fontes de alerta e os quadros novos tocam arquivos de outras ondas. **Nenhuma fonte chama `alert_raise` na sua transação:** cada uma só emite evento de outbox (padrão que `config_ingest` já usa) e o consumidor de T8 levanta/limpa o alerta em transação própria e idempotente (inbox); falha do alerta nunca desfaz ingestão, despacho ou fechamento de mudança.

| Arquivo (alheio) | Gancho | Dono do gancho | Serialização |
|---|---|---|---|
| `Tarantula-SERVER/src/config_ingest.rs` | eventos `config.collection_failed`/`version_created` já existem; T3/T8 só consomem | ninguém edita; T8 só lê | — |
| `Tarantula-SERVER/src/host_keys.rs` | evento de outbox para `asset_host_key.changed` (`host_keys.rs:461` hoje só audita) | T8 | um commit, Integrador (T-02) |
| `Tarantula-SERVER/src/retention.rs` | evento `retention.run_failed` | T8 | idem |
| `Tarantula-SERVER/src/git_export.rs` | `status.stalled` já existe; T8 só consome | — | — |
| `Tarantula-SERVER/src/dispatch.rs`, `jobs.rs` | `kind = "change.apply"`, regras de lease/cancelamento de T5/T7, fechamento da mudança na transação de `finish` | **T5** | um escritor; T7 só chama |
| `Tarantula-AGENT/src/jobs.rs`, `session.rs`, `package.rs` | despacho de `change.apply`, quadros `CHANGE_RESULT` e `LOG_V1` | **T6** para `change.apply`/`CHANGE_RESULT`; **T11** para `LOG_V1`, **depois** de T6 integrado | Integrador, em ordem |
| `schedules.rs`, `schedules_api.rs` | tipos do SERVER, purga de status | **T12** | um escritor (trilha de agendas) |

## Dependência nova

Somente **`lettre`** (SMTP) é **crate nova de rede**: **aprovada pelo responsável com versão fixa (DEC-130 #10)**, sujeita ao relatório de dependência (P-01) e à revisão do Sênior antes do merge; sem o relatório e a revisão a crate não entra no lockfile. Todo o resto usa o que já está no lockfile: `regex` via `device-model::pattern`, `similar` (diff), `ring` (HMAC, SHA-256, Ed25519), `hyper`+`tokio-rustls`+`webpki-roots` (webhook), `async-nats`. T9 entrega o relatório P-01 da onda (T3 não adiciona dependência).

## Provas exigidas em toda tarefa

Teste de banco com `TARANTULA_TEST_REQUIRE_DB=1`, dono NOSUPERUSER, papel runtime sem LOGIN (T-03), informando executados × ignorados; **mutação provada** (até 8 por tarefa, só predicados de segurança e regras novas: quebrar, ver falhar, restaurar, conferir por hash) com controle positivo em cada recusa; linha de cada rota na matriz T-04; lint do OpenAPI 0; `cargo fmt/clippy/test` conforme CLAUDE.md. Nada acima de E2 sem laboratório (E3) e nada vira "compatível" (DEC-113).

## O que NÃO está decidido (técnico, não bloqueia)

- Extensão aditiva do esquema de modelo (`error_patterns` de ação, delimitadores de bloco): T6 e T2 dependem dela para escrita real e para blocos por modelo; o contrato escolhe delimitação **na regra** e recusa ação sem `error_patterns` (fail closed). Decisão do Gerente (Pergunta 6).
- Orçamento de desempenho da avaliação (10 mil ativos × 60 regras): hipótese em T3, **medir** antes de afirmar.
- Rollback automático após verificação falha; retry de `uncertain`; execução de mudança multi-ativo com uma confirmação.
- Detecção e decisão de correção **autônoma no AGENT** offline (precisa de motor de regras no AGENT): fora da v1 (DEC-130 #1).
- Rotação de segredo por agenda (interpretação): Pergunta 14.
- **Histórico de status 90 d (P-46):** a tabela é `agent_asset_status_events` (`0020_agent_status_events.sql:7`); a purga é de **T12** (bloco 0300), só dos eventos de status, item a item, mantendo `agent_event_receipts` (antirreplay; FK `ON DELETE RESTRICT`, `0020:16-18`): ver T12.
- Retenção de resultados de conformidade, agregados, mudanças, entregas e sino (P-46 não cobre): provisório em cada arquivo, Pergunta 15.

## Perguntas abertas

Cada uma tem recomendação e **o contrato já a adota como provisória**; a tarefa dependente só precisa da resposta antes do aceite. As marcadas **RESPONDIDA** seguem a DEC-130 (10/11/2026) e são definitivas.

1. **[RESPONDIDA, DEC-130 #1: só mudanças já criadas e autorizadas pelo SERVER; o AGENT não detecta nem decide correção sozinho]** **O que dispara uma escrita offline?** O AGENT não tem motor de regras. Recomendação: na v1, offline executa **mudanças já criadas e autorizadas pelo SERVER** e entregues ao AGENT (autorização com `offline_ok`, prazo ≤ teto), mesmo que o SERVER fique isolado depois; **sem detecção/decisão autônoma no AGENT** (reservada: `trigger = rule_violation`, recusada pelo AGENT v1). Autonomia plena exigiria compartilhar o motor de regras com o AGENT e fica fora da v1.
2. **[RESPONDIDA, DEC-130 #2: basta o ato do administrador da organização; sem grant `change.apply` concedido por outro administrador. Mudança manual feita por operador continua exigindo grant (DEC-126 #4)]** **Autorização de automação exige grant do próprio administrador?** Resposta adotada: criar ou renovar a autorização de automação é ato do Administrador da organização (`automation.manage`, auditado), sem grant de outra pessoa. Consequência de desenho: a correção automática, ao disparar, exige que o **vínculo de `authorized_by` siga ativo** (T7), e a mudança manual de operador não muda.
3. **[RESPONDIDA, DEC-130 #3: valores provisórios e configuráveis]** **Valores de teto de escrita (DEC-035).** Máximo da instalação 7 dias; padrão por organização `restore` 4 h, `manual` 4 h, `remediation` (correção automática) 24 h, todos configuráveis; janela online 15 min segue provisória (a DEC-130 não a cita).
4. **Um ativo pode estar no escopo de várias políticas?** O mockup sugere "migrado" para uma. Recomendação: permitir, avaliar cada política em separado e avisar na publicação; trava por ativo e limite de ciclo contêm conflito de correções.
5. **Níveis de severidade:** o mockup mostra crítico/médio/baixo. Recomendação: três níveis (`critical`, `medium`, `low`), sem "alto".
6. **Extensão do esquema de modelo:** (a) `error_patterns` em ação (sem isso o AGENT não distingue comando rejeitado: ação não gravável); (b) delimitadores de bloco; (c) passo que **envia o corpo de uma versão** para `restore` (hoje inexpressável; o conteúdo bruto vem pelo canal de artefatos, preso à mudança e ao *hash*). Recomendação: campos/passos opcionais aditivos em `tarantula.model/v1` (modelos existentes não mudam de hash); até lá `restore` fica desligado e a ação sem `error_patterns` é recusada.
7. **Escrita por REST/SNMP:** recomendação, fora da OND-04; só ações de sessão (SSH, Telnet).
8. **Quem recebe o sino:** recomendação, administradores e operadores com vínculo ativo; leitor não.
9. **Operador:** reconhece/silencia alerta (silêncio ≤ 7 d; administrador ≤ 30 d), lê logs do AGENT e cria relatório de problema? Recomendação: sim aos três; leitor não.
10. **[RESPONDIDA, DEC-130 #10: `lettre`, versão fixa, com relatório P-01 e revisão do Sênior]** **SMTP:** relé por instalação (configuração do SERVER; a organização só escolhe destinatários). A escolha de `lettre` está feita; o limite sobre **destinatários** é a Pergunta 18.
11. **Suspensão × mudança aceita (DEC-071):** manter (continua); o Administrador global pode cancelar explicitamente `authorized`/`prepared`. Falha de verificação não faz rollback automático; pessoa cria nova mudança `restore`.
12. **Confirmar a própria solicitação:** recomendação, permitido em mudança manual (um operador com grant + TOTP); modo "corrigir com aprovação" nasce solicitado pelo sistema e exige um humano com grant.
13. **"Corrigir tudo":** recomendação, por ativo (uma mudança com até 20 passos, uma confirmação); entre ativos, confirmação em lote só se aprovada.
14. **Agenda "rotação de segredo do cofre":** recomendação, rotação **interna** do SERVER (sem escrever em equipamento); trocar senha de equipamento é mudança (escrita) e fica fora da v1.
15. **Retenção provisória:** resultados históricos e agregados diários 365 d; mudanças e passos 365 d; entregas de notificação 90 d; sino 90 d. Confirmar.
16. **Fuso** dos agregados diários e do resumo diário: recomendação, UTC rotulado na v1 (não há fuso por organização).
17. **Prazo da autorização de automação (consequência de DEC-035/DEC-130 #2).** O prazo da autorização de automação fica limitado ao teto do tipo `remediation` (24 h, provisório): sem renovação por reinício (DEC-035) e sem grant, o administrador da organização precisa renová-la **a cada ≤ 24 h** para a correção automática continuar. Recomendação: manter o teto por tipo de ação (DEC-035) e permitir, por organização, um **teto próprio configurável** para o prazo da autorização de automação (≤ máximo da instalação, 7 dias), em `write_ceilings` com `action_type = automation`. Decidir antes do aceite de T7.
18. **Destinatários de e-mail (P-43).** P-43 vale para webhook **e** SMTP, mas o contrato só limita o **relé** (configuração do SERVER). Recomendação: o relé é configuração do **Administrador global**; destinatários livres por organização (sintaxe validada, CR/LF recusados), com **limite de taxa por organização** (provisório: 60 mensagens/h, excedente descartado **com contador visível**) e sem lista de domínios. Alternativa: lista de domínios permitidos do administrador global, como no webhook.
19. **Administrador global e autorização de automação.** A DEC-130 #2 dispensa o grant do Administrador da organização; a matriz mantém `G` (grant, DEC-126 #4) para o Administrador global criando automação em organização sem vínculo. Recomendação: manter `G` até o responsável dizer que a dispensa vale também para ele.
