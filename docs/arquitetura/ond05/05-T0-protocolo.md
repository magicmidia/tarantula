> Parte do [CONTRATO-OND-05](../CONTRATO-OND-05.md) (índice, matriz de permissões, regras transversais e perguntas abertas). Um arquivo por tarefa. **Rascunho (05-T1b, achados H2 e M10 da revisão do Sênior). Passo SERIAL do Integrador, antes das trilhas A, B e C. Revisão do Sênior obrigatória (protocolo/contratos: CLAUDE.md, "Roteamento").**

## Protocolo da OND-05 (05-T0)

Fontes: revisão do Sênior (H2, M10), DEC-128 #4 (protocolo 1.3/1.4 ainda não lançados), DEC-124/130, [CONTRATO-OND-05](../CONTRATO-OND-05.md) ("Contratos transversais com o AGENT"), `Tarantula-SERVER/protocol/agent_session.proto`, `Tarantula-SERVER/crates/contracts/**`, `Tarantula-SERVER/src/agents.rs` (`PROTOCOL_MINOR = 4` em `agents.rs:62`; minor negociado por sessão em `agents.rs:970`), `Tarantula-SERVER/src/operation_package.rs`, `Tarantula-AGENT/src/jobs.rs` (`kind_of`/`schedule_kind_of` em `jobs.rs:434-445`: um `kind` desconhecido é tratado como **coleta de configuração**), 04-T1/T2 (padrão de *minor* mínimo por mensagem: `MIN_PROTOCOL_MINOR` em `contracts/src/{agent_log,credential_bundle,operation_package}.rs`).

### Por que existe

O rascunho espalhava os campos do protocolo por T2, T4, T5 e T7 ("T2 → T4 → T5 → T7" no `.proto`). Três problemas, achados H2/M10 do Sênior:

1. **SERVER novo, AGENT velho (despacho).** Um AGENT que não conhece `discovery.run`, `port.check` ou `neighbors.collect` recebe um `JobAssignment` com `kind` estranho e, em `jobs.rs:434-445`, **o trata como coleta de configuração do ativo**: executa uma operação **diferente da autorizada**, com credencial do ativo. Fail-open.
2. **SERVER novo, AGENT velho (terminal).** Quadros `Terminal*` são campos novos do `ServerFrame`; o protobuf os **ignora em silêncio** num AGENT que não os declara. O SERVER esperaria o `TerminalOpenResult` por 15 s e daria um erro opaco, ou pior: uma sessão `connecting` sem dono.
3. **Ordem de integração frágil.** Quatro tarefas editando o mesmo `.proto` e `contracts` em sequência, com numeração "provisória", é a receita de colisão de campos (LIÇÕES 12).

### O que o T0 entrega (todos os campos e tipos aditivos, de uma vez)

Em `agent_session.proto`, `crates/contracts/**` e `operation_package.rs` (dono único: T0; as tarefas T2/T4/T5/T7/T8 **só consomem**):

| Onde | Conteúdo |
|---|---|
| `JobAssignment.kind` | vocabulário `discovery.run`, `port.check`, `neighbors.collect` (+ `DiscoveryAssignment`, `PortCheckAssignment`, sem campo extra para vizinhos) |
| `OperationPackageBody` | `discovery_scopes`, `terminal_read_credentials` (+ `telnet_organization_enabled` se ainda não existir; T8 o lê) |
| `AssetAssignment` | `management_address`, `telnet_asset_enabled` (se ainda não existir) |
| `AgentFrame` | `DiscoveryResult`, `TerminalOpenResult`, `TerminalData`, `TerminalClose`, `TerminalWindow` |
| `ServerFrame` | `TerminalOpen`, `TerminalData`, `TerminalResize`, `TerminalClose`, `TerminalWindow` |
| Envelope | `TerminalAuthorization{body, signature, key_id}` (rótulo de domínio próprio; na v1 só `mode = READ`) |
| Cargas | constantes/prefixos `TARANTULA_AGENT_DISCOVERY_V1`, `…PORTCHECK_V1`, `…NEIGHBORS_V1` e o esqueleto dos *codecs* (o conteúdo é de T3/T4/T5) |

A numeração do índice continua **provisória** até o T0: o Integrador a confere contra o `.proto` do dia e a **congela neste arquivo** (tabela final com número, nome, *minor*). Reservar números não usados é permitido; **reutilizar** número de campo removido não é (LIÇÕES 12).

### Subida do *minor* e portão de despacho

1. **`PROTOCOL_MINOR`** sobe (hoje **4**, `agents.rs:62`; DEC-128 #4 permite porque o 1.4 não foi lançado: o Integrador escolhe entre reutilizar o 4 ou ir a 5 e registra a escolha) e cada grupo ganha uma constante `MIN_PROTOCOL_MINOR` própria em `contracts` (`DISCOVERY_MIN_MINOR`, `PORTCHECK_MIN_MINOR`, `NEIGHBORS_MIN_MINOR`, `TERMINAL_MIN_MINOR`), no padrão de `agent_log::MIN_PROTOCOL_MINOR`.
2. **O SERVER só despacha** `discovery.run`, `port.check`, `neighbors.collect` para uma sessão de AGENT cujo *minor* **negociado** (`agents.rs:970`) seja ≥ a constante do tipo. As rotinas de candidatos de T2/T4/T5 recebem o *minor* negociado como parâmetro (ou o filtram por join com a presença do AGENT): job elegível só a AGENT novo. Job de AGENT antigo **não** é despachado nem falha: fica `queued` com `wait_reason = agent_outdated` (visível na API e na tela, T2/T4/T5/T10).
3. **O SERVER só envia quadros de terminal** (`TerminalOpen`…) a sessão com *minor* ≥ `TERMINAL_MIN_MINOR`; abaixo disso `POST …/terminal-sessions` devolve **`409 terminal_agent_outdated`** (nenhum ticket, nenhuma linha de sessão) e `terminal-availability` mostra `agent_outdated` (T7).
4. **O AGENT recusa `kind` desconhecido** (`unknown_kind`): em `jobs.rs`, o `kind` **vazio** (legado) continua a coleta de configuração, e **qualquer outro valor não reconhecido** fecha o job com falha `unknown_kind`, **sem tocar o ativo, sem credencial, sem socket**. Muda `kind_of`/`schedule_kind_of`; a mudança é do T0 (arquivo do AGENT: Integrador). Recusa de tipo conhecido-mas-não-suportado (AGENT sem `socket2`, por exemplo) usa o código do próprio tipo, não este.
5. **O AGENT recusa quadro de terminal que não negociou** (`protocol_error`, contado) e **ignora** campo novo de mensagem antiga (comportamento do protobuf): provado, não suposto.

### Provas exigidas (cada uma com controle positivo; mutação onde indicado)

1. **Despacho por *minor* (SERVER):** AGENT de sessão com *minor* abaixo ⇒ `discovery.run`/`port.check`/`neighbors.collect` **não** são entregues e ficam `queued` com `agent_outdated`; no *minor* igual são entregues (controle). Um AGENT que sobe o *minor* (reconexão) recebe o que esperava. **Mutação 1:** remover o filtro de *minor* ⇒ o teste do job entregue a AGENT antigo falha.
2. **Terminal por *minor* (SERVER):** *minor* baixo ⇒ `409 terminal_agent_outdated`, 0 quadros enviados, 0 tickets; *minor* suficiente ⇒ `201`. **Mutação 2:** remover a checagem ⇒ falha.
3. **`unknown_kind` (AGENT):** `kind = "x.novo"` ⇒ job fechado com `unknown_kind`, **0 coletas, 0 sockets, 0 leituras do cofre**; `kind = ""` ⇒ coleta de configuração como hoje; `kind = "facts.collect"` ⇒ fatos (controles positivos). **Mutação 3:** restaurar o *fallback* para configuração ⇒ o teste do `kind` desconhecido falha (hoje seria aceito: é a evidência do achado).
4. **Compatibilidade (golden):** mensagem nova serializada decodifica num decodificador **sem** os campos (simulado com o `.proto` anterior congelado em fixture) sem erro e sem alterar os campos antigos; `JobAssignment` com `kind` novo + campos 17–19 não corrompe `JobAssignment` antigo.
5. **Numeração:** teste que lê o `.proto` e falha se um número de campo foi reutilizado ou duplicado (a tabela congelada acima é a fonte); `buf`/lint se o projeto já o usa (conferir; **não** adicionar ferramenta).
6. **Limites de mensagem:** cada mensagem nova respeita o teto de `contracts::operation_package` (índice); teste de tamanho máximo aceito e acima recusado.
7. Gates: `cargo fmt --all -- --check`, `cargo clippy --workspace --all-targets --offline -- -D warnings`, `cargo test --workspace --offline --no-fail-fast`; lint do OpenAPI não muda (sem rota nova neste passo), mas `agent_session.proto` e `contracts` passam pelos testes de contrato existentes.

### Invariantes

- **P0-1 (H2)** Nenhum `kind` desconhecido vira coleta; o AGENT recusa e o SERVER não despacha tipo novo a AGENT que não o negociou.
- **P0-2 (H2)** Nenhum quadro de terminal vai a AGENT sem o *minor* necessário; a recusa é imediata e visível (`409`/`agent_outdated`), nunca espera de 15 s.
- **P0-3 (M10)** Todos os campos/tipos aditivos têm **um** dono e uma numeração congelada; as tarefas posteriores não editam o `.proto`.

### Dependências e riscos

Depende só do estado atual de 02-T13 (pacote), 03-T13 (jobs) e 04-T1/T2 (padrão de *minor*). Bloqueia T2, T3, T4, T5, T7, T8 (a parte de protocolo; a lógica de cada uma segue em paralelo depois). Riscos: (a) subir o *minor* para um valor que o AGENT de campo já anuncia com outro significado (conferir `agents.rs` e o AGENT antes de fixar o número); (b) o AGENT em pesquisa/laboratório com binário antigo passa a ver trabalhos `agent_outdated` (esperado: é o comportamento correto, e é visível); (c) o filtro por *minor* na rotina SQL de candidatos toca a mesma rotina que 0160/0161/0230 já refizeram: **somar** a rotina nova por tipo (já é regra do índice), nunca substituir `dispatch_candidates`.

### Migrações

Nenhuma (SERVER `0400–0499` e AGENT `0030–0049` seguem como no índice; este passo não consome faixa).

## Tabela final congelada (implementada em 05-T0, 11/11/2026)

Fonte de verdade: `Tarantula-SERVER/protocol/agent_session.proto`. O teste `crates/contracts/tests/agent_session_ond05.rs` (`what_05_t0_added_is_exactly_the_frozen_table`) lê o `.proto` e falha se o que o T0 acrescentou difere desta tabela (a tabela do teste e esta são a mesma). **Nenhum número foi reutilizado**; os números provisórios do índice foram confirmados sem mudança.

| Mensagem | Campo | Nº | *Minor* mínimo | Quem preenche |
|---|---|---|---|---|
| `AgentFrame` | `DiscoveryResult discovery_result` | 80 | 5 (`DISCOVERY_MIN_MINOR`) | T3 |
| `AgentFrame` | `TerminalOpenResult terminal_open_result` | 90 | 5 (`TERMINAL_MIN_MINOR`) | T8 |
| `AgentFrame` | `TerminalData terminal_data` / `TerminalClose terminal_close` / `TerminalWindow terminal_window` | 91 / 92 / 93 | 5 | T8 |
| `ServerFrame` | `TerminalOpen terminal_open` | 40 | 5 | T7 |
| `ServerFrame` | `TerminalData` / `TerminalResize` / `TerminalClose` / `TerminalWindow` | 41 / 42 / 43 / 44 | 5 | T7 |
| `JobAssignment` | `DiscoveryAssignment discovery` | 17 | 5 | T2 |
| `JobAssignment` | `PortCheckAssignment port_check` | 18 | 5 (`PORTCHECK_MIN_MINOR`) | T4 |
| `JobAssignment` | 19 livre (**não reservado**); `neighbors.collect` não tem campo próprio | — | 5 (`NEIGHBORS_MIN_MINOR`) | T5 |
| `OperationPackageBody` | `repeated DiscoveryScopeEntry discovery_scopes` | 23 | 5 | T2 |
| `OperationPackageBody` | `repeated CredentialReference terminal_read_credentials` | 24 | 5 | T7 |
| `AssetAssignment` | `string management_address` | 4 | 5 | T4 |
| `OperationPackageBody.telnet_organization_enabled` (8), `AssetAssignment.telnet_asset_enabled` (3) | **já existiam** (02-T13); nada a acrescentar | — | — | T8 só lê |

Mensagens novas (conteúdo completo em `NEW_MESSAGES` do teste): `DiscoveryAssignment` (1–10), `PortCheckAssignment` (1–7), `DiscoveryScopeEntry` (1–13), `DiscoveryCredentialRef` (1–4), `DiscoveryWindow` (1–3), `DiscoveryResult` (1–5: `organization_id, job_id, fencing_token, seq, payload`), enums `TerminalMode` (`UNSPECIFIED=0, READ=1, WRITE=2`) e `TerminalTransport` (`UNSPECIFIED=0, SSH=1, TELNET=2`), `TerminalAuthorization` (envelope `body, signature, key_id`), `TerminalAuthorizationBody` (1–16, os campos da tabela do T7), `TerminalOpen` (`session_id, organization_id, authorization, cols, rows`), `TerminalOpenResult`, `TerminalData`, `TerminalResize`, `TerminalClose` (`reason`), `TerminalWindow` (`credit_bytes`; zero é o aviso de vida de 15 s).

**Decisões de tipo (afastamentos do rascunho do índice, mesmo significado):** (1) `terminal_read_credentials` reutiliza `CredentialReference` (o índice dizia `TerminalReadCredential`, mesmo formato): a disjunção de H1 é por lista (campo 24 × campo 12), não por tipo. (2) Todos os quadros de terminal levam `organization_id` além de `session_id`, porque o AGENT é compartilhado entre organizações. (3) `TerminalAuthorizationBody` ficou no `.proto` (o T7 só o preenche; o T8 só o verifica); `mode` e `transport` são enums fechados.

### *Minor*: escolha registrada

**`PROTOCOL_MINOR` foi a 5; a 1.4 não foi reaproveitada.** O AGENT compilado antes do T0 (laboratório, desenvolvimento) já anuncia 1.4 e consegue pedir jobs: com a 1.4 reaproveitada ele negociaria "minor suficiente" e receberia `discovery.run` sem conhecê-lo, e o teste de "AGENT antigo" seria vazio (o único minor abaixo, 3, nem pede job). Constantes em `tarantula_contracts::job_kind` (`LATEST_MINOR = 5`, `DISCOVERY_MIN_MINOR`, `PORTCHECK_MIN_MINOR`, `NEIGHBORS_MIN_MINOR`, `TERMINAL_MIN_MINOR`, todas 5 e separadas para que um grupo futuro suba sem arrastar os outros); `agents.rs` usa `PROTOCOL_MINOR = LATEST_MINOR`. O SERVER aceita o *hello* 4 e o 5 e negocia o menor.

**O AGENT continua anunciando 1.4** (`JOBS_MIN_MINOR`) **até T3, T4, T5 e T8 estarem integrados**: o SERVER lê "minor 5 negociado" como "este AGENT executa todos os tipos e o terminal da 1.5"; anunciar 5 antes entregaria a um AGENT incompleto trabalho que ele recusaria (`kind_not_implemented`) e quadros de terminal que derrubam a sessão. **Quem fecha a OND-05 sobe o anúncio do AGENT para `LATEST_MINOR`** (uma linha, `PROTOCOL_MINOR_WITH_JOBS` em `session.rs`). Até lá `agent_outdated` / `409 terminal_agent_outdated` é o comportamento correto e visível.

### O que foi implementado

- **`.proto` e binding** regenerados por `tools/gen-proto.py generate` (selo `GENERATED.sha256` atualizado). **`crates/contracts`:** `job_kind.rs` (vocabulário de `kind`, *minors*, `deliverable`, `terminal_supported`), `discovery_result.rs`, `port_check.rs`, `neighbors.rs` (prefixos `TARANTULA_AGENT_DISCOVERY_V1`, `…PORTCHECK_V1`, `…NEIGHBORS_V1`, tetos e checagens de forma `check_*` que nomeiam o campo), `terminal.rs` (rótulo de domínio `tarantula/terminal-authorization/signature/v1\0`, `signing_input`, tetos de quadro, `check_*`, `encode_body`/`decode_body`), `operation_package.rs` (`MAX_DISCOVERY_SCOPES`, `MAX_TERMINAL_READ_CREDENTIALS`, `check_ond05_sections`). Nenhuma lógica de descoberta, topologia ou terminal.
- **SERVER:** `dispatch::poll_negotiated(…, negotiated_minor)`; `dispatch::poll` passou a ser a sessão mais antiga (só tipos estabelecidos: falha fechada); `agents.rs`: `PROTOCOL_MINOR`, `terminal_gate(minor) -> Err(TerminalAgentOutdated)` (`STATUS = 409`, `PROBLEM_CODE = "terminal_agent_outdated"`, `AVAILABILITY_REASON = "agent_outdated"`), quadros novos do AGENT respondidos com erro fechado até T2/T7 os servirem, `job_assignment` com os campos novos vazios, `dispatch::WAIT_REASON_AGENT_OUTDATED`. `poll` também deixou de ler um `kind` desconhecido como coleta de configuração (no SERVER também).
- **AGENT (`jobs.rs`):** `kind_refusal(kind)`: vazio, `config.collect`, `facts.collect` e `change.apply` seguem como hoje; `discovery.run`/`port.check`/`neighbors.collect` ⇒ `kind_not_implemented` (lista `IMPLEMENTED_PROTOCOL_1_5_KINDS`, vazia: T3/T4/T5 acrescentam o seu); **qualquer outro ⇒ `unknown_kind`**. É o primeiro passo de `take` (antes de repositório, cofre, `JobStart` e rede), com segunda camada em `prepare`; o job fecha `FAILED` com o código e relatório vazio. **Decisão (a mais simples):** `kind_not_implemented` é código próprio, não `unknown_kind`: o tipo existe no vocabulário e a lista de implementados muda a cada tarefa. Quadro de terminal recebido ⇒ `protocol_errors()` +1 e `UnexpectedFrame` (sessão encerrada).
- Literais de `AssetAssignment` dos testes do AGENT ganharam `..Default::default()` (`tests/package.rs`, `tests/change_e2e.rs`, `session.rs`).

### Provas: mapa

(1) `tests/dispatch.rs`: `a_job_of_protocol_1_5_waits_…` e `a_kind_this_routine_does_not_serve_…` (banco real; controle: tipo estabelecido entregue no mesmo poll; a reconexão com o *minor* recebe o que esperava). (2) `agents.rs`: `a_terminal_opens_only_for_an_agent_that_negotiated_the_terminal_minor` (**só o portão**: a rota e o `409` vêm no T7). (3) `Tarantula-AGENT/src/jobs/kind_tests.rs` (servidor gRPC real em loopback com roteiro; controles: `""` e `facts.collect` seguem para as checagens de coleta). (4) `agent_session_ond05.rs`: peer antigo escrito à mão e o contrato anterior congelado em `tests/fixtures/agent_session_pre_ond05.proto`. (5) mesmo arquivo, `no_field_number_is_repeated…` mais um controle que fabrica número repetido, nome repetido e reutilização de `reserved`. (6) `check_*` e `operation_package::ceiling_tests`. (7) ver "Execução" no relatório da trilha.

### Execução (11/11/2026, `CARGO_TARGET_DIR=C:/tarantula-target-e3`)

`python -X utf8 tools/verificar.py run --afetados`: **VERDE COM RESSALVAS, passou 1386, falhou 0, ignorado 1** (fmt e clippy `-D warnings` ok; `server/lib` 250, `server/compartilhado(23)` 342 contra PostgreSQL descartável, `server/outbox` 25, `contracts/lib` 78, `contracts/compartilhado(2)` 20, `agent/lib` 208, `agent/compartilhado(49)` 463). `python -X utf8 tools/gen-proto.py check`: `OK: bindings == gerados e selos conferem`; `proto_in_sync` (AGENT) passou na suíte acima. Puladas (9) e impedidas (4) são as de laboratório/volume pequeno de sempre (lista no relatório do `verificar`), nenhuma do que este passo alterou. Uma primeira rodada reprovou `log_shipper::every_event_the_agent_logs_is_in_the_catalog` (o evento `job_refused` não estava no catálogo `agent_log::CODES`): corrigido acrescentando `job_refused` (componente `collector`, escopo organização). **Não executado:** `cargo test --workspace` completo (só o `--afetados`, conforme a regra da trilha); nada de laboratório (E3).

### Mutações (8; quebrar, ver falhar, restaurar, conferir por hash; 11/11/2026)

Todas **mortas**, e cada arquivo restaurado conferido por SHA-256 antes e depois (o script de mutação imprime `restored: True`).

| # | Mutação | Onde | Teste que falhou |
|---|---|---|---|
| 1 | remover o filtro de *minor* do despacho | `dispatch.rs` (`poll_negotiated`) | `tests/dispatch.rs::a_job_of_protocol_1_5_waits_…` |
| 2 | portão do terminal sempre aberto | `agents.rs` (`terminal_gate`) | `agents::tests::a_terminal_opens_only_for_…` |
| 3 | `kind` desconhecido volta a ser coleta (o *fallback* da evidência do achado) | `jobs.rs` (`kind_refusal`) | `kind_tests::an_unknown_kind_closes_the_job_…` e `only_the_vocabulary_runs_…` |
| 4 | número de campo repetido (91 → 90) | `agent_session.proto` | `no_field_number_is_repeated_…` e `what_05_t0_added_is_exactly_the_frozen_table` |
| 5 | tipo da 1.5 que o AGENT não executa deixa de ser recusado | `jobs.rs` | `kind_tests::a_kind_of_protocol_1_5_that_the_agent_does_not_run_yet_…` |
| 6 | `poll` volta a ler `kind` desconhecido como configuração (SERVER) | `dispatch.rs` | `tests/dispatch.rs::a_kind_this_routine_does_not_serve_…` |
| 7 | quadro de terminal não negociado deixa de ser contado | `jobs.rs` (`receive`) | `kind_tests::a_terminal_frame_that_was_not_negotiated_…` |
| 8 | rótulo de domínio do terminal igual ao do pacote | `terminal.rs` | `the_signed_body_of_the_terminal_round_trips_and_its_label_is_its_own` |

Sobreviventes: nenhum. (A mutação 4 também derruba `the_reader_does_catch_…`, porque o controle fabrica a mutação por troca de texto sobre o `.proto` já alterado: efeito colateral inofensivo.)

### Não provado, riscos e dívidas

1. **Teto do corpo do pacote.** O corpo tem teto de 5 MiB, fixo também no `CHECK` de `operation_packages` (migração 0181). No teste dos tetos (11/11/2026), com UUIDs e todas as seções antigas cheias, o corpo pesa 4,84 MB; por isso `MAX_DISCOVERY_SCOPES = 16` e `MAX_TERMINAL_READ_CREDENTIALS = 1.500` (e não 64 e 10.000: com esses o corpo chegava a 6,27 MB). Subir o teto exige migração nova (não feita: este passo não tem faixa; **decisão do Gerente** se 16 escopos / 1.500 referências não bastarem). **Corrigido em 05-T8 / TAG2 (decisão do Gerente, 12/11/2026):** o teto de itens de `terminal_read_credentials` passou a ser o das referências de coleta (`MAX_TERMINAL_READ_CREDENTIALS = MAX_CREDENTIAL_REFERENCES` = 10.000: até 2 por ativo de 5.000); o de 1.500 recusava o pacote inteiro, coleta incluída, com 751 ativos × 2 credenciais. O que não couber (teto de itens ou os bytes que as outras seções deixam, ~400 KB com todas cheias) fica **fora do pacote** — só a seção do terminal, nunca a coleta —, visível e auditado uma vez por revisão (`operation_package.terminal_withheld`, migração 0454); o terminal fica indisponível para esses ativos. O campo 24 só vai ao AGENT que negociou o minor 5. (O restante de `check_ond05_sections` continua recusando o pacote inteiro: escopos de descoberta e endereços de gestão.)
2. **O filtro por *minor* em `poll` roda depois da seleção de `dispatch_candidates`** (até 16 linhas, mais antigas primeiro): uma fila de jobs `neighbors.collect` de um AGENT antigo esconderia os estabelecidos atrás dela. As rotinas de candidatos de T2/T4/T5 devem receber o *minor* e filtrar **na consulta SQL**, que é onde `wait_reason = agent_outdated` é calculado (este passo só exporta a constante; não há migração).
3. `neighbors.collect` entrou em `poll` (mesmo *pipeline* de `facts.collect`, como o T5 pede) para o ponto de despacho ter controle positivo; a ingestão do relatório é do T5 (até lá o SERVER fecha o job como `report_rejected`).
4. O AGENT que recusa com `unknown_kind`/`kind_not_implemented` envia `JobFinish FAILED` com **relatório vazio**: T2/T4/T5 precisam aceitar `FAILED` com código fechado e sem relatório no seu fechamento (o caminho de coleta o rejeita).
5. **Não instrumentado:** "0 sockets e 0 leituras do cofre" na recusa de `kind` não tem espião: prova-se o rastro observável (nenhum `JobStart`, nenhum `CredentialRequest`, nada na tabela local), e que o passo vem antes de tudo (mutação). Aplicar `check_ond05_sections` no AGENT (`package.rs`) e no SERVER ao emitir fica com T2/T4/T7/T8, que preenchem as seções.
6. `protocol_errors()` é contador do processo; o T8 o troca por contagem por sessão.
7. Nada foi lançado nem homologado: a 1.5 é protocolo de desenvolvimento (DEC-128 #4).
