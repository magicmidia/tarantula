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
