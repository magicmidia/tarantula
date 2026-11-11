# OND-05 — Contrato de descoberta, topologia, terminal remoto e ferramentas (índice)

**Estado: RASCUNHO (05-T1); aguarda o Gerente e a revisão do Sênior do modelo de ameaça.** Nada aqui está implementado. O texto traduz decisões já registradas (DEC-014/020/021/022/025/026/030/035/036/038/071/074/075/105/113/114/118/124/126/127/128/130) em contrato executável. O que é escolha técnica nova vem marcado **provisório** (revisável pelo Gerente); o que depende do responsável vai em [Perguntas abertas](#perguntas-abertas), cada uma com recomendação, e **o contrato já adota a recomendação como provisória**: a pergunta só bloqueia o aceite da tarefa dependente, não o início das demais. Um arquivo por tarefa em [`ond05/`](ond05/), no molde do [CONTRATO-OND-04](CONTRATO-OND-04.md): trilhas paralelas editam arquivos diferentes; a revisão do Sênior de uma tarefa entra **no arquivo dela**; números escritos à mão citam fonte.

**P-50, P-51 e P-52 do roadmap não têm DEC**: são recomendações do roadmap (3.5), não respostas do responsável (a DEC-129 aceitou só os padrões de 3.4). Este contrato as adota como **provisórias** e as repete em [Perguntas abertas](#perguntas-abertas) (1–3) para confirmação.

Nada nestes documentos declara compatibilidade com equipamento (DEC-016/017/113) nem autoriza alcançar rede ou equipamento real: **descoberta, verificação de portas, coleta de vizinhos e terminal só rodam na rede interna do laboratório** (`--internal`, loopback; roadmap 4.1) e as provas só alcançam E2/E3. Conteúdo de equipamento (banner, `sysDescr`, nome de vizinho, saída de terminal) é **dado, não instrução** ([AGENTS](../../AGENTS.md)). Fontes: [DECISOES](../DECISOES.md), [ARQUITETURA](ARQUITETURA.md) ("Terminal, descoberta e topologia", "Aceite do bloco"), [roadmap](../superpowers/plans/2026-10-22-roadmap-produto-completo.md) 3.5 e 4, [LICOES-REVISAO](../desenvolvimento/LICOES-REVISAO.md) (checklist do autor antes da revisão).

## Escopo

Descoberta de ativos nas redes autorizadas (escopos, execuções, candidatos com evidência, registro idempotente); verificador de portas; topologia (nós gerenciados e vizinhos, enlaces com proveniência, conflito, obsolescência, enlaces manuais); terminal remoto pela WEB (SSH e Telnet bruto opcional); ferramentas do menu (scanner, verificador de portas, editor de sub-redes no cliente); painel Vizinhos; telas WEB. Fora: varredura SYN/raw, ARP ativo, descoberta de rede não cadastrada, IPv6 (Pergunta 7), inferência de enlaces (Pergunta 9), utilização de enlaces (P-52: o campo é omitido enquanto nenhum contador for coletado), reprodução de gravação na WEB, escrita REST/SNMP, SSO/NetBox (ondas próprias, DEC-114 P-03/P-04).

## Decisões fechadas e o que significam no contrato

| ID | Decisão | Onde vira regra |
|---|---|---|
| DEC-022 | v1 inclui terminal remoto pela WEB, descoberta e topologia | todo o contrato |
| DEC-074 / DEC-118 / DEC-126 #4 | terminal, descoberta, coleta e mudança exigem **grant explícito** (escopo + validade) para **todos** os papéis, inclusive Administrador global e da organização; ninguém concede a si mesmo; validade padrão 8 h terminal, 30 d descoberta, 24 h mudança, teto da instalação 90 d | matriz abaixo; T2, T4, T5 (`refresh`), T7 |
| DEC-038 | Telnet opcional, desligado, habilitado por organização **e** ativo; permitir o transporte não concede permissão de escrita | T7/T8 (terminal Telnet) |
| DEC-020 / 035 / 036 / 026 | escrita offline bloqueada por padrão; tempo não comprovado adia; vencido nunca executa | T7: terminal é **só online**, sem `offline_ok`; tempo não comprovado **recusa** a abertura (não há fila de terminal) |
| DEC-071 | trabalho aceito conserva autorização; pacote de organização suspensa é vazio | T2/T4/T5 (jobs aceitos) e T7 (terminal **não é** trabalho aceito: encerra; exceção declarada, Pergunta 11) |
| DEC-030 | AGENT exclusivo ou compartilhado; credenciais, resultados e SQLite isolados por organização | T2/T3 (candidatos e MAC nunca cruzam organizações), T8 |
| DEC-105 | auditoria sem segredo e sem conteúdo | auditoria de cada tarefa; **nunca** teclas, saída, comando, banner bruto |
| DEC-113 / DEC-014 / DEC-015 | laboratório ≠ homologação; AGENT offline; escala sem teto arbitrário | T11; descoberta/terminal só enquanto há sessão; limites são provisórios, **não capacidade medida** |
| DEC-130 #1 / DEC-124 | offline só executa o que o SERVER criou; sessão concorrente da mesma identidade de AGENT substitui a anterior | terminais morrem com o fluxo gRPC (T8) |
| P-50 / P-51 / P-52 | limites do terminal, da descoberta e utilização de enlaces | **provisórios** (sem DEC): T7, T2/T3, T5 |

Valores numéricos são provisórios, não capacidade medida (DEC-015). Cada número que **não** vem de P-50/P-51 ou de uma DEC está marcado no arquivo da tarefa como "escolha do contrato".

## Tarefas, dependências e faixas de migração

Faixa total reservada **`0400`–`0499`** do SERVER (a OND-04 usou `0200`–`0399`; última migração existente no momento da redação: `0311`), em blocos de 10 por tarefa. Dentro do bloco: `+0` implementação, `+1` correções da revisão do Sênior (a migração integrada é imutável: [LICOES](../desenvolvimento/LICOES-REVISAO.md) 12), `+2…+9` extras da mesma tarefa. Blocos sem migração prevista ficam **reservados e vazios**. Migrações do AGENT seguem numeração própria: a última existente é `0020` (`0020_log_ring.sql`); `0017`–`0019` ficam com a OND-04/T6 e `0021`–`0024` com a OND-04/T11; a OND-05 usa **`0030`–`0049`**: T3 `0030`–`0034`, T5 (parte AGENT) `0035`–`0039`, T8 `0040`–`0044`, T4 `0045`–`0046`. Lacunas são aceitas; o Integrador confere a ordem e acrescenta a linha em `Tarantula-SERVER/tests/fixtures/migrations.sha256` (hash com LF).

| Tarefa | Arquivo | Depende de | Revisão do Sênior | Migrações |
|---|---|---|---|---|
| 05-T1 | este índice, [ond05/05-T1-modelo-de-ameaca-terminal.md](ond05/05-T1-modelo-de-ameaca-terminal.md) e os demais de `ond05/` | decisões acima | **obrigatória** (modelo de ameaça) | — |
| 05-T2 Descoberta no SERVER | [05-T2-descoberta-server.md](ond05/05-T2-descoberta-server.md) | 01R-T5 (grants), 02-T13 (pacote), 03-T13 (jobs) | **obrigatória** (isolamento, RLS, evidência não confiável) | 0400 |
| 05-T3 Descoberta no AGENT | [05-T3-descoberta-agente.md](ond05/05-T3-descoberta-agente.md) | T2 (mensagens e pacote), 03-T10 (credenciais) | **obrigatória** (parser de entrada de rede, escopo, protocolo) | 0410 (reservado, vazio); AGENT 0030–0034 |
| 05-T4 Verificador de portas | [05-T4-verificador-portas.md](ond05/05-T4-verificador-portas.md) | T2 (escopo, pacote), T3 (módulo de sondas) | sim (alvo fora de escopo) | 0420; AGENT 0045–0046 |
| 05-T5 Topologia no SERVER (+ parte AGENT `neighbors.rs`) | [05-T5-topologia-server.md](ond05/05-T5-topologia-server.md) | 03-T12 (ingestão), 03-T14 (agendas), 03-T3 (modelo), T2 | **obrigatória** (RLS, reconciliação, isolamento) | 0430; AGENT 0035–0039 |
| 05-T6 WEB Topologia | [05-T6-web-topologia.md](ond05/05-T6-web-topologia.md) | T5 (API) | não | — (0440 reservado) |
| 05-T7 Terminal no SERVER | [05-T7-terminal-server.md](ond05/05-T7-terminal-server.md) | T1, 01R-T5, 03-T5/T9/T10, 04-T5/T7 (travas), 02-T13 | **obrigatória** (maior risco do produto) | 0450 (+0452 gravação) |
| 05-T8 Terminal no AGENT | [05-T8-terminal-agente.md](ond05/05-T8-terminal-agente.md) | T7 (protocolo congelado), 03-T5/T6 (SSH, Telnet) | **obrigatória** | 0460 (reservado, vazio); AGENT 0040–0044 |
| 05-T9 WEB Terminal | [05-T9-web-terminal.md](ond05/05-T9-web-terminal.md) | T7 (API e WS) | **obrigatória** (entrada não confiável no navegador) | — (0470 reservado) |
| 05-T10 WEB Ferramentas e Vizinhos | [05-T10-web-ferramentas-vizinhos.md](ond05/05-T10-web-ferramentas-vizinhos.md) | T2, T4, T5 (API) | não | — (0480 reservado) |
| 05-T11 Aceite | [05-T11-aceite.md](ond05/05-T11-aceite.md) | tudo | — | — (0490 reservado) |
| 05-T12 Revisão do Sênior | só aqui | tudo | — | — |

**T12 (Sênior):** relatório sobre o conjunto, com arquivo:linha e evidência × hipótese, sem alterar contrato. A revisão de cada tarefa obrigatória entra no arquivo da tarefa **antes** de integrar; T7, T8 e T9 são revisadas em conjunto (a fronteira SERVER↔AGENT↔navegador é onde o risco mora).

### Trilhas paralelas sugeridas (arquivos disjuntos; Integrador único nos compartilhados)

| Trilha | Sequência | Arquivos exclusivos |
|---|---|---|
| A — descoberta | T2 → T3 → T4 | `Tarantula-SERVER/src/{discovery,discovery_api,port_checks,port_checks_api}.rs`, `tests/{discovery,port_checks}.rs`, migrações 0400/0420; `Tarantula-AGENT/src/{discovery,oui,port_check}.rs`, `tests/discovery_*.rs`, migrações AGENT 0030–0034, 0045–0046 |
| B — topologia | T5 (SERVER) → T5 (AGENT) → T6 | `src/{topology,topology_api}.rs`, `tests/topology.rs`, migração 0430; `Tarantula-AGENT/src/neighbors.rs`; `Tarantula-WEB/resources/js/Pages/Topology/**`, `Controllers/Topology*.php` |
| C — terminal (revisão obrigatória a cada passo) | T7 → T8 → T9 | `src/{terminal,terminal_api,terminal_ws,terminal_recording}.rs`, `tests/terminal*.rs`, migrações 0450/0452; `Tarantula-AGENT/src/terminal.rs`, `tests/terminal_*.rs`, migrações AGENT 0040–0044; `Components/Terminal.vue`, `Components/AssetTerminalTab.vue`, `Controllers/TerminalSession*.php`, `lib/terminal*.ts` |
| D — ferramentas | T10 após T4 e T5 | `Pages/Tools/**`, `Components/AssetNeighborsPanel.vue`, `lib/subnet.ts`, `Controllers/Tools*.php` |
| E — laboratório/aceite | T11 (Júnior), em paralelo a partir de T2 | `tools/lab-sim/**` (ou onde a OND-04/T15 o pôs), `docs/desenvolvimento/ond05-verificacao.md` |

T3 só começa pela parte de protocolo depois que T2 congelar as mensagens e o campo do pacote; T8 depois que T7 congelar `TerminalOpen`/`TerminalAuthorizationBody`; T6 e T10 podem avançar sobre a OpenAPI assim que T5/T2/T4 a congelarem, com `ServerApi` falso.

## Arquivos compartilhados e quem os integra

Cada tarefa entrega **fragmento** (patch de rota, trecho OpenAPI, linha de `catalog!`); o Integrador (Gerente ou Pleno designado, T-02) aplica em janela serial, na ordem da coluna "Ordem".

| Arquivo compartilhado | O que a OND-05 muda | Quem entrega o fragmento | Ordem |
|---|---|---|---|
| `Tarantula-SERVER/src/authorization.rs` | capacidades novas (uma linha cada em `catalog!`; a ordem é a de `GET /roles`); variante nova de `Target` para escopo de descoberta (ver T2); regras em `role_rule` | T2, T5, T7 | T2 → T5 → T7 |
| `Tarantula-SERVER/src/http.rs`, `lib.rs`, `main.rs` | rotas, `AppState` (registro de sessões de terminal, chave de gravação), rota WebSocket | T2, T4, T5, T7 | por tarefa |
| `Tarantula-SERVER/protocol/admin.openapi.yaml` | operações novas (lint com 0 violações) | cada tarefa | por tarefa |
| `Tarantula-SERVER/protocol/agent_session.proto`, `crates/contracts/**` | mensagens e *codecs* (numeração conferida pelo Integrador; ver [Contratos transversais](#contratos-transversais-com-o-agent-aditivos-protocolo-ainda-não-lançado)) | T2, T4, T5, T7 | T2 → T4 → T5 → T7 |
| `Tarantula-SERVER/src/operation_package.rs` | campos aditivos do pacote: escopos de descoberta (T2), endereço de gestão por ativo (T4), credenciais somente-leitura de terminal (T7) | T2, T4, T7 | T2 → T4 → T7 |
| `Tarantula-SERVER/src/dispatch.rs`, `jobs.rs` | tipos de job `discovery.run` (T2), `port.check` (T4), `neighbors.collect` (T5). **Não** substituir `dispatch_candidates` (já refeita em 0161 e 0230; [LICOES](../desenvolvimento/LICOES-REVISAO.md) 12): cada tarefa cria a **sua** rotina de candidatos e `dispatch.rs` as soma | T2, T4, T5 | T2 → T4 → T5 |
| `Tarantula-SERVER/src/agents.rs` | registro em memória de quadros de terminal por sessão de AGENT (`outbound` do fluxo), roteamento de `Terminal*` | T7 | única |
| `Tarantula-SERVER/src/schedules.rs`, `schedules_api.rs` | tipo de agenda `neighbors` (uma linha), usado pelo T5 | T5 | após T5-SERVER |
| `Tarantula-SERVER/src/audit_read.rs` | chaves novas na lista fechada de `details` (`DETAIL_KEYS`, linha 57) | T2, T5, T7 | por tarefa |
| `Tarantula-SERVER/tests/authorization_matrix.rs`, `tests/fixtures/migrations.sha256` | linhas de matriz (4 papéis × própria, outra, suspensa, vínculo revogado, sem sessão, sessão revogada) e manifesto | cada tarefa | por tarefa |
| `Tarantula-SERVER/Cargo.toml` (+ lockfile) | só se o responsável aprovar WebSocket por crate (Pergunta 4) | T7 | após aprovação |
| `Tarantula-AGENT/src/{jobs,session,package,config}.rs`, `Cargo.toml` | despacho de `discovery.run`/`port.check`/`neighbors.collect`, quadros de terminal, leitura dos campos novos do pacote, limites; `socket2` e *features* do `windows-sys` (Pergunta 5) | T3, T4, T5-AGENT, T8 | T3 → T4 → T5 → T8 |
| `Tarantula-WEB/routes/web.php`, `app/Services/ServerApi.php`, `resources/js/Components/AppLayout.vue`, `SettingsLayout.vue`, `app/Http/Middleware/SecurityHeaders.php` | rotas, adaptador, entradas de menu (Topologia, Ferramentas), `connect-src` da CSP quando ela for completada | T6, T9, T10 | por tarefa |
| `Tarantula-WEB/resources/js/Pages/Assets/Show.vue` | **duas** abas novas (Terminal, T9; painel Vizinhos, T10): cada tarefa entrega um **componente próprio**; a importação e o registro da aba são uma linha do Integrador | T9, T10 | T9 → T10 |
| `Tarantula-WEB/package.json`, lockfile | dependências de navegador aprovadas (Perguntas 5 e 6) | T6, T9 | após aprovação |
| `docs/STATUS-IMPLEMENTACAO.md`, `docs/DECISOES.md` | só o Gerente | — | — |

## Regras transversais

1. **Operação sobre equipamento exige grant** (DEC-126 #4), para todos os papéis, por ativo (ou, na descoberta, por escopo), com escopo e validade; recalculado **na decisão** e a cada revalidação, nunca em cache. Ninguém concede a si mesmo. Descoberta e verificador usam o grant `discovery.run`; vizinhos (`refresh`) usam `collection.run`; terminal usa `terminal.open` e, em escrita, também `change.apply`.
2. **Escrita em equipamento = duas travas independentes** (CONTRATO-OND-04, regra 1). O **terminal de escrita não é atalho**: exige `change.apply` **e** uma autorização assinada verificada pelo AGENT (`TerminalAuthorization`), TOTP, motivo, interruptor por organização desligado por padrão, e credencial de escrita; o modo **leitura** só existe com credencial somente-leitura (o equipamento impõe o privilégio, não um filtro de texto). Desenho, alternativas e recomendação em [T7](ond05/05-T7-terminal-server.md) e [T1](ond05/05-T1-modelo-de-ameaca-terminal.md).
3. **Escopo verificado pelo AGENT no pacote assinado, antes de tocar qualquer IP.** O pedido do SERVER é uma proposta; o AGENT cruza com o escopo do **pacote** (ou, no terminal, com a autorização assinada e o pacote), recusa o job inteiro se qualquer alvo sai do escopo e só sonda por um tipo que prova a verificação (T3). O SERVER confere de novo (API, banco, resultado). Três camadas, cada uma com mutação provada isolada.
4. **Falha fechada e visível** (CONTRATO-OND-04, regra 2; LIÇÕES 6): limite excedido, vocabulário desconhecido, tamanho acima do teto, relógio não comprovado, modelo sem fluxo de login, credencial ausente: recusa com código estável e auditada, **nunca** descarte silencioso nem corte do dado.
5. **Sem segredo** em evidência, candidato, enlace, auditoria, log, relatório, quadro de terminal, gravação não cifrada, argv, URL, erro ou arquivo temporário. Credencial **nunca** chega ao navegador nem ao SERVER em claro; `Zeroizing` onde existir; prova: varredura ponta a ponta com marcador plantado de propósito (LIÇÕES 9).
6. **Conteúdo de equipamento é dado** (LIÇÕES 13): banner, `sysDescr`, `sysName`, nome de vizinho, descrição de porta e saída de terminal passam por limite de tamanho, filtro de controle e vocabulário; a WEB os mostra como **texto** (nunca HTML) e nenhum deles seleciona modelo, comando ou destino sozinho.
7. **Isolamento entre organizações:** `organization_id` em tudo, FKs compostas, RLS `FORCE`, `PTA20` em toda rotina, `SECURITY DEFINER` com `search_path` fixo e `REVOKE … FROM PUBLIC`; mesma faixa de IP em duas organizações **nunca** funde candidatos, nós, enlaces ou sessões; AGENT compartilhado nunca carrega evidência (MAC, banner, vizinho) de uma organização para outra.
8. **Estados com duas camadas:** condição no `UPDATE` **e** gatilho no banco (como `jobs_guard`, 0091), com teste de cada transição proibida, inclusive por SQL direto e pelo dono do schema. Trilhas históricas (observações, eventos de sessão, execuções) sem `UPDATE`/`DELETE` para o runtime.
9. **Tempo:** idade e validade pelo instante central durável (`clock_timestamp()`); o relógio do AGENT é só evidência (`observed_skewed`); duração de terminal no AGENT por relógio monotônico; janela de descoberta avaliada pelo AGENT com tempo comprovado (DEC-036): não comprovado ⇒ não inicia.
10. **Idempotência e concorrência:** mutação com `Idempotency-Key`; recurso com revisão com `If-Match`; estado e autorização lidos sob trava e recalculados na decisão (LIÇÕES 3); corrida provada com transação aberta, não com repetição.
11. **Eventos via outbox/inbox** (DEC-071/082): efeito idempotente, evento ≤ 64 KiB (T-07), ordem por revisão no payload. Nada pesado na transação HTTP; encerrar sessão de terminal é rápido e não espera o AGENT.
12. **PHP só adapta** (WEB): a decisão de papel, capacidade, TOTP, estado, escopo, validade e limite é do SERVER; a WEB esconde o que o SERVER já negaria, nunca decide. **A WEB não retransmite o WebSocket do terminal**: o navegador fala com o SERVER pela mesma origem (proxy reverso); o PHP só emite o pedido do ticket.
13. **API:** convenções do CONTRATO-OND-03 (401 → 404 → 403 → 400; RFC 9457; cursor opaco, padrão 50, máximo 100; ETag/`If-Match`; lint do OpenAPI com 0 violações). Rotas abaixo ficam sob `/api/v1/organizations/{o}/` salvo indicação. Toda rota nova entra em `tests/authorization_matrix.rs`.
14. **Escrita de laboratório:** nenhuma prova de OND-05 escreve em equipamento real; terminal de escrita só contra persona de laboratório (E3); nada vira "compatível" (DEC-113).

## Matriz de permissões consolidada (T-04)

`A` permitido; `A*` permitido e, para o Administrador global sem vínculo, a leitura é auditada (DEC-105); `G` exige grant explícito com escopo e validade (DEC-126 #4: vale para o Administrador global, o da organização e o Operador; ninguém concede a si mesmo); `P` conforme o próprio (só o que é seu); `—` negado (`403`). Capacidades marcadas **nova** entram em `catalog!` de `Tarantula-SERVER/src/authorization.rs`; `Capability::ALL` é a fonte de contagem (não escreva o total à mão).

| Capacidade | Admin. global | Admin. org. | Operador | Leitor | Notas |
|---|---|---|---|---|---|
| `discovery_scope.manage` (**nova**) | A* | A | — | — | escopos CIDR, exclusões, protocolos, limites, janela, credenciais SNMP do escopo; é ato de administrador (DEC-074: operador não configura política) |
| `discovery.read` (**nova**) | A | A | A | — | escopos, execuções, candidatos. Candidatos expõem IPs, banners e portas de hosts **não cadastrados**: informação de reconhecimento, fora do Leitor (provisório, Pergunta 8) |
| `discovery.run` (existe, grant) | G | G | G | — | iniciar/cancelar execução **e** verificador de portas. Alvo: `Target` de escopo (T2) ou de ativo (T4); grant de escopo `organization` ou `site` cobre escopos do site; grant `tag`/`asset` não cobre escopo de descoberta |
| `discovery.triage` (**nova**) | A | A | A | — | ignorar/restaurar candidato; **registrar** exige também `asset.create` |
| `asset.create` (existe) | A | A | A | — | já é a regra do inventário (DEC-075); registrar candidato = criar ativo |
| `topology.read` (**nova**) | A | A | A | A | grafo, enlaces, vizinhos do ativo (como `asset.read`) |
| `topology_link.manage` (**nova**) | A* | A | — | — | enlace manual, resolver conflito, vincular nó vizinho a ativo (provisório: só administrador, Pergunta 10) |
| `collection.run` (existe, grant) | G | G | G | — | **Redescobrir** (`topology/refresh`): um job `neighbors.collect` por ativo coberto pelo grant |
| `terminal.open` (existe, grant) | G | G | G | — | abrir sessão (leitura). Alvo: ativo |
| `change.apply` (existe, grant) | G | G | G | — | **além** de `terminal.open`, no **mesmo ativo**, para o modo escrita |
| `terminal_session.read` (**nova**) | A* | A | P | — | lista/detalhe: administrador vê todas da organização; Operador só as próprias |
| `terminal_session.terminate` (**nova**) | A* | A | — | — | encerrar sessão **alheia**; o dono sempre encerra a própria (só exige vínculo) |
| `terminal_recording.read` (**nova**) | A* | A | — | — | baixar gravação (auditado como leitura sensível); inexistente se a gravação estiver desligada |
| `terminal_policy.manage` (**nova**) | A* | A | — | — | interruptor de escrita, gravação, tetos de inatividade/duração, credencial somente-leitura por ativo exige `credential.manage`; ligar escrita/gravação exige TOTP |
| `credential.manage` (existe) | A* | A | — | — | vincula a credencial somente-leitura do terminal ao ativo (T7) |

Papel não permite: Operador não configura escopo, política de terminal nem enlace manual; Leitor nunca muta nem vê candidatos; criação/suspensão de organização continua do global (DEC-073). **Contar o total de capacidades novas em `Capability::ALL` na integração** (data da contagem no STATUS).

## Contratos transversais com o AGENT (aditivos, protocolo ainda não lançado)

Numeração e *minor* conferidos pelo Integrador (DEC-128 #4: protocolo 1.3/1.4 não lançados). Hoje: `AgentFrame` usa 1–7, 20–24, 40, 60; `ServerFrame` 1–8, 20–22; `JobAssignment` até 16; `OperationPackageBody` até 22 (`agent_session.proto`, lido em 11/11/2026). Proposta **provisória** de numeração (o Integrador pode mudar, não o significado):

| Onde | Campo/mensagem | Tarefa |
|---|---|---|
| `JobAssignment.kind` | `discovery.run`, `port.check`, `neighbors.collect` (+ campos 17–19: `DiscoveryAssignment`, `PortCheckAssignment`, sem campo extra para vizinhos) | T2, T4, T5 |
| `OperationPackageBody` | `repeated DiscoveryScopeEntry discovery_scopes = 23` | T2 |
| `AssetAssignment` | `string management_address = 4` (endereço de gestão aprovado; criado em T4, reutilizado por T7/T8) | T4 |
| `OperationPackageBody` | `repeated TerminalReadCredential terminal_read_credentials = 24` | T7 |
| `AgentFrame` | `DiscoveryResult discovery_result = 80`; `TerminalOpenResult terminal_open_result = 90`; `TerminalData terminal_data = 91`; `TerminalClose terminal_close = 92`; `TerminalWindow terminal_window = 93` | T2/T3, T7/T8 |
| `ServerFrame` | `TerminalOpen terminal_open = 40`; `TerminalData terminal_data = 41`; `TerminalResize terminal_resize = 42`; `TerminalClose terminal_close = 43`; `TerminalWindow terminal_window = 44` | T7/T8 |
| cargas dentro de `JobFinish.report` / quadro | `TARANTULA_AGENT_DISCOVERY_V1\n`+JSON (lote de candidatos), `TARANTULA_AGENT_PORTCHECK_V1\n`+JSON, `TARANTULA_AGENT_NEIGHBORS_V1\n`+JSON | T3, T4, T5 |
| envelope assinado | `TerminalAuthorization{body, signature, key_id}` com rótulo de domínio próprio | T7/T8 |

Cada quadro e carga tem arquivo de contrato próprio (o da tarefa); tetos de mensagem seguem `contracts::operation_package`.

## Dependências novas

Nenhuma entra sem aprovação do responsável (instrução desta tarefa; a P-01 de DEC-114 permitiria ao Gerente adotar licença permissiva, mas crates de rede/criptografia e a superfície do terminal voltam ao responsável). Cada uma tem relatório de dependência (nome, versão exata, licença, transitivas, `cargo audit`/`cargo deny`) e revisão do Sênior antes do lockfile. Resumo em [Perguntas abertas](#perguntas-abertas) 4–6 e 12:

| Candidata | Onde | Recomendação |
|---|---|---|
| WebSocket do SERVER: feature `ws` do `axum` (traz `tokio-tungstenite`/`tungstenite`; **não** estão no lockfile hoje) **ou** implementação própria mínima sobre `hyper` | SERVER (T7) | feature `ws` com versão fixa; relatório P-01 (Pergunta 4) |
| `socket2` direto + *features* do `windows-sys` (ICMP sem privilégio, cache de vizinhos) | AGENT (T3) | aprovar; `socket2` já está no lockfile (Pergunta 5) |
| xterm.js (`@xterm/xterm` e `@xterm/addon-fit`; `@xterm/headless` só em testes) | WEB (T9) | aprovar (Pergunta 6) |
| biblioteca de layout de grafo (`d3-force`) | WEB (T6) | aprovar `d3-force`; layout hierárquico escrito no projeto (Pergunta 6) |
| tabela OUI (dado da IEEE) embutida | AGENT (T3) | gerar por ferramenta Python, versionada com data e origem; licença a confirmar (Pergunta 12) |

## Provas exigidas em toda tarefa

Teste de banco com `TARANTULA_TEST_REQUIRE_DB=1`, dono NOSUPERUSER, papel runtime sem LOGIN (T-03), informando executados × ignorados; **mutação provada** (até 8 por tarefa, só predicados de segurança e regras novas: quebrar, ver falhar, restaurar, conferir por hash) com **controle positivo** em cada recusa; linha de cada rota na matriz T-04; lint do OpenAPI 0; `cargo fmt/clippy/test` conforme CLAUDE.md; WEB: `php artisan test`, `npm.cmd run typecheck`, `npm.cmd run build`, `vendor/bin/pint --test`. Nada acima de E2 sem laboratório (E3) e nada vira "compatível" (DEC-113). O Pleno informa executado, não executado e impedido, e registra o que a revisão do Sênior encontrou no arquivo da tarefa.

## O que NÃO está decidido (técnico, não bloqueia)

- **Formato de vizinhos por modelo:** `interfaces` e `neighbors` ainda não têm formato fixo (03-T20 linha 14; 03-T19: "capturas com hash", e `neighbors` não exercitado em quase nenhuma persona). `lldp_neighbors` existe no AGENT (`collector/snmp/mod.rs:181`) mas nenhum job o chama. O T5 define o registro canônico (`TARANTULA_AGENT_NEIGHBORS_V1`) e **duas** fontes: SNMP LLDP-MIB (existe) e saída de sessão por extensão aditiva do modelo (Pergunta 9b, análoga à Pergunta 6 da OND-04); até lá, vizinhos de sessão-texto ficam **não suportados** (visível), nunca adivinhados.
- **Várias instâncias do SERVER:** o relé do terminal é em memória do processo que segura o fluxo do AGENT; com mais de um processo, o WebSocket precisa chegar ao mesmo processo. A v1 supõe **um processo** (Pergunta 13).
- **Dimensionamento:** nenhum limite deste contrato foi medido (DEC-015): descoberta de 4.096 hosts a 50 hosts/s dá no mínimo ~82 s só de agendamento (conta direta de P-51); sessões simultâneas e grafo de 1.000+ nós são hipóteses a **medir** em T11/T6.
- **Agenda de vizinhos e de descoberta:** `neighbors` entra como tipo de agenda (T5); descoberta agendada fica fora da v1 (execução é sempre pedida por pessoa com grant).
- **Gravação:** reprodução na WEB, retenção definitiva e chave rotacionável (Pergunta 14).

## Perguntas abertas

Cada uma tem recomendação e **o contrato já a adota como provisória**; a tarefa dependente só precisa da resposta antes do aceite.

1. **P-50 (terminal): modos e limites.** Recomendação (adotada): leitura exige `terminal.open`; escrita exige também `change.apply` **e** a segunda trava (autorização assinada), TOTP e interruptor da organização; motivo obrigatório (10–500 caracteres); inatividade 10 min (só entrada do usuário conta); duração máxima 4 h; 3 sessões simultâneas por usuário (por organização); 2 por ativo, 32 por AGENT, 20 por organização (escolha do contrato); gravação **desligada** por padrão. **Pergunta 1b — como o modo leitura é imposto?** Um terminal interativo não permite classificar comando por texto (ARQUITETURA); sem barreira, `terminal.open` sozinho escreveria configuração e esvaziaria `change.apply`. Alternativas: (A, **recomendada**) modo leitura só com **credencial somente-leitura** vinculada ao ativo (privilégio imposto pelo equipamento); sem ela, leitura indisponível (`409`); (B) filtro de comandos por modelo no AGENT (frágil, quebra interatividade e contradiz a ARQUITETURA); (C) leitura só como rótulo de governança (**descartada**: contorna a regra 1). Escape explícito, **não adotado**: interruptor por organização "leitura com a credencial do ativo", com TOTP e aviso permanente "leitura não imposta pelo equipamento".
2. **P-51 (descoberta): limites.** Adotado: 64 sondas concorrentes por AGENT, 50 hosts/s, máximo 4.096 hosts por execução, janela opcional (UTC). Escolhas do contrato: 16 portas TCP, 3 credenciais SNMP por escopo, 64 CIDRs permitidos e 256 exclusões por escopo, 2 execuções ativas por organização, uma por AGENT por vez, prazo de execução 30 min, execução não iniciada expira em 24 h.
3. **P-52: utilização de enlaces.** Adotado: exibir somente se coletada; na v1 nenhum contador é coletado e o campo é **omitido** da API e da tela.
4. **WebSocket no SERVER.** `axum 0.8.9` está sem `ws` e o lockfile não tem `tungstenite`. Alternativas: (A, **recomendada**) feature `ws` do `axum` com versão fixa e relatório P-01 (parser de quadros maduro; o terminal é a superfície de maior risco e um parser de quadros novo escrito à mão seria mais um parser de entrada não confiável); (B) subconjunto mínimo próprio de RFC 6455 sobre `hyper` (sem extensões, sem fragmentação, `SHA-1` do aperto via `ring`), com fuzz; (C) sem WebSocket: *long polling* (não atende interatividade). T7 implementa o relé e os limites sobre uma interface de quadros que as duas primeiras satisfazem; o adaptador de transporte é o último passo.
5. **ICMP sem privilégio e cache de vizinhos no AGENT.** Linux: socket de ping (`SOCK_DGRAM`/`IPPROTO_ICMP`, depende de `net.ipv4.ping_group_range`; sem permissão a liveness cai para TCP e o resumo da execução diz `icmp_unavailable`); Windows: `IcmpSendEcho`. Exige `socket2` direto (já no lockfile) e *features* `Win32_NetworkManagement_IpHelper` no `windows-sys` já usado (`Tarantula-AGENT/Cargo.toml`). Recomendação: aprovar com relatório P-01; **sem SYN bruto, sem ARP ativo**, sem binário auxiliar com privilégio (ARQUITETURA admitiria "mecanismo mínimo revisado"; não é necessário na v1).
6. **Dependências de navegador.** xterm.js (`@xterm/xterm` e o addon de ajuste `@xterm/addon-fit`, MIT; `@xterm/headless` só em teste para provar sequências hostis; **nenhum outro addon**) e `d3-force` (ISC) para a "teia"; o layout **hierárquico** é escrito no projeto (níveis por busca em largura a partir dos nós-raiz, ordenação por baricentro, limitado). Recomendação: aprovar as duas, versões exatas no relatório P-01 (nomes e licenças a conferir no relatório; **não** os cito como verificados aqui).
7. **IPv4 apenas e faixas privadas apenas na v1.** Escopo IPv6 é recusado (`422 ipv6_unsupported`); faixa fora de RFC 1918 e 100.64.0.0/10 é recusada (`422 range_not_private`), salvo decisão posterior. Recomendação: manter (varrer endereço público é risco legal e de abuso, e `/64` não cabe em 4.096 hosts). Alternativa: marca `allow_public` por escopo, só do Administrador global, com TOTP.
8. **Quem vê candidatos.** Recomendação: Administrador global, da organização e Operador; Leitor não. Alternativa: Leitor vê só contagens.
9. **Topologia.** (a) **Inferência:** `inferred` fica no vocabulário **sem nenhuma regra na v1** (ARQUITETURA: "sem inventar enlaces"). (b) **Fonte de vizinhos em sessão-texto:** extensão aditiva opcional do modelo (`neighbor_table`: expressão com grupos nomeados por linha, mesmo motor `regex` linear); até lá só SNMP LLDP-MIB. Recomendação: (a) manter sem regras; (b) aprovar a extensão aditiva (modelos existentes não mudam de hash), como a Pergunta 6 da OND-04.
10. **Enlace manual:** quem cria. Recomendação: só administrador (inventário é administrado; operador edita atributos do ativo, DEC-075). Alternativa: Operador com `asset.update` sobre as duas pontas.
11. **Suspensão da organização.** Terminal: **encerra** as sessões e recusa novas (não é trabalho aceito com recibo: é canal vivo); descoberta/portas: execução já **iniciada** termina, a **não iniciada** é recusada pelo AGENT (pacote vazio, sem escopo) e o SERVER não despacha: exceção declarada e conservadora a DEC-071 (sondar rede é efeito externo). Confirmar.
12. **Tabela OUI:** origem (registro público da IEEE), licença/atribuição e data a confirmar no relatório P-01; recomendação: gerada por ferramenta Python em `tools/`, embutida e versionada (`oui_version`, data), sem consulta de rede em tempo de execução.
13. **Um processo de SERVER.** Recomendação: documentar que o relé do terminal exige o proxy reverso mandar o WebSocket ao mesmo processo que segura o fluxo do AGENT (afinidade) ou operar com um processo; clusters ficam para a OND-07.
14. **Gravação do terminal:** só **saída** (nunca teclas), cifrada com chave dedicada por organização, 64 MiB por sessão, retenção 30 d configurável, leitura só de administrador e auditada, **sem reprodução na WEB** (download). Confirmar prazo e o limite; recomendação: como escrito.
15. **Telnet no terminal.** Além das duas chaves de DEC-038: (a) mudança do endereço de gestão de um ativo **desliga** o Telnet do ativo até novo ato do administrador (gatilho novo em `assets`, migração 0450; o Telnet não tem âncora de chave de host e a credencial iria a um IP novo); (b) `terminal_settings.telnet_enabled` próprio, desligado, ligado por administrador com TOTP. Recomendação: adotar (a) e (b); o terminal Telnet mostra aviso permanente de transporte sem cifra.
16. **Renovação da sessão web pelo terminal.** O terminal não deve ser encerrado por inatividade HTTP enquanto a pessoa digita. Recomendação: entrada do usuário renova a atividade da sessão web no máximo uma vez por minuto (a saída **nunca** renova; os 8 h absolutos valem sempre). Alternativa: não renovar (o terminal cai aos 15 min de inatividade HTTP).
17. **Retenção (provisória):** execuções, candidatos e portas verificadas 365 d / observações de descoberta 90 d / verificações de porta 30 d; enlaces obsoletos e observações de topologia 365 d / 90 d; sessões de terminal (metadados) 365 d; tickets 24 h. Confirmar.
18. **Exportar CSV do scanner** (mockup; roadmap 1.4 o lista sem decisão). Recomendação: fora da v1; candidatos são consultados na tela. Alternativa: exportação CSV só para quem tem `discovery.read`, sem MAC.
