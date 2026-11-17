# Parte do CONTRATO-OND-03: estado de armazenamento do AGENT visível no SERVER e na WEB (FIM-B)

## Estado de armazenamento do AGENT (REQ-019, DEC-025, DEC-138)

**Problema.** Com o volume do AGENT cheio, descoberta, `port_check`, `change.apply` e coleta falham com `storage_full` (03-T5b/T5c), mas nada do estado do volume chegava ao SERVER: o operador só descobria pela recusa. DEC-138 deixou "heartbeat com estado de armazenamento (opção B via `LogBatch`)" pendente; o Gerente decidiu a opção B.

**Desenho.**

- **Protocolo (aditivo, ainda 1.4, sem subir major nem minor).** `LogBatch` ganha o campo opcional `StorageStatus storage = 3` (`agent_session.proto`); `StorageStatus { string level = 1; uint64 free_mib = 2; bool collection_paused = 3; }`. `level` é do vocabulário fechado `ok | low | full`; `free_mib` é o livre arredondado PARA BAIXO em MiB. `payload` pode ser vazio quando o quadro só leva o estado. Bindings regenerados por `tools/gen-proto.py generate` (selo `GENERATED.sha256`); o congelamento de `agent_session_ond05.rs` ganhou as linhas `LogBatch storage 3` e `StorageStatus ...`.
- **AGENT.** `StorageGuard::report()` (`storage_guard.rs`) lê a ÚLTIMA avaliação do monitor, sem medir nem tocar em arquivos: `full` = coletas pausadas (qualquer causa, inclusive medição impossível: falha fechada); `low` = ainda ativo, mas livre abaixo do limiar de retomada (`resume_at`); `ok` = acima dele. `log_shipper::ship` anexa o estado a CADA chamada da sessão de sincronização (inclusive sem log a enviar: é quando o volume está cheio que ele mais importa); sem guarda (store sem `with_storage_guard`) e sem log, nada sai.
- **SERVER.** `agents.rs::log_step` chama `agent_logs::record_storage` (confere vocabulário e teto em Rust, `contracts::agent_log::check_storage`) e, se o quadro só leva o estado, não o conta como lote de log recusado. Migração **0610** (`0610_agent_storage_state.sql`): tabela `agent_storage_state` (uma linha por organização e AGENT: o último estado, sem histórico; RLS `FORCE`, política só do dono, runtime sem privilégio), rotina de escrita `agent_storage_report` (SECURITY DEFINER, `search_path` fixo, portão `agent_log_gate` da 0290: contexto de organização `PTA20`, sessão corrente e vínculo ativo `PTA01`, organização suspensa não grava) e de leitura `agent_storage_states` (SECURITY DEFINER, `agent_admin_access`, só vínculo ativo, só os AGENTs pedidos). `reported_at` é o instante CENTRAL (`clock_timestamp()`), nunca o do AGENT (DEC-036).
- **API.** `GET .../agents` e `GET|PATCH .../agents/{id}` devolvem `storage: null | {level, free_mib, collection_paused, reported_at_unix_seconds}` (`AgentStorage` no OpenAPI, `lint` com 0 violações). `null` = nunca relatou (ou vínculo que não é ativo). `api-client`: `Agent.storage: Option<AgentStorage>` (leitura tolerante: SERVER antigo sem o membro, nível desconhecido vira `Other`). CLI/TUI: usam a mesma API; `agents get` mostra o objeto aninhado e `--json` o devolve; a tabela de `agents list` só lista campos escalares (não mostra `presence` nem `reported` também). `check_parity.py`: 0 pendentes.
- **WEB.** `OverviewController::agents` repassa `storage` só se estiver no vocabulário (senão `null`); `AgentsCard.vue` mostra a pílula `Armazenamento: cheio/baixo/ok` (componente `StatusPill` existente; o título traz MiB livres, pausa e há quanto tempo foi informado); `attentionItems` ganha `agent-storage-full` (erro) e `agent-storage-low` (aviso) a partir dos dados lidos (a mesma lista derivada que já existia; vínculo encerrado não conta). Sem visual novo.

**Compatibilidade (SERVER e AGENT saem juntos).**

| AGENT | SERVER | Resultado |
|---|---|---|
| novo | novo | estado visível |
| antigo | novo | não relata: `storage: null` ("nunca relatou"), nada quebra |
| novo | antigo | o campo 3 é ignorado (proto3); quando não há log a enviar, o quadro leva `payload` vazio e o SERVER antigo o conta em `rejected_batches` (ruído na tela de logs; nenhum dado se perde e a sessão segue). Por isso saem juntos. |
| antigo | antigo | inalterado |

**Alerta.** Não há mecanismo de alertas operacionais no SERVER reaproveitável sem inventar regra nova; o aviso fica na lista de atenção da Visão geral (derivada no front). Alerta persistente/notificável de "AGENT com armazenamento cheio" é **dívida**.

**Provas (executado em 17/11/2026, ver saída no relatório).** `StorageGuard::report` ok/baixo/cheio com histerese, arredondamento e falha de medição (`storage_guard.rs`); `ship` com e sem guarda (`tests/log_shipper.rs`); ponta a ponta com SERVER real e sessão mTLS: volume cheio, depois com espaço, estado substituído e nenhum lote recusado (`tests/log_shipper_e2e.rs`); persistência, substituição, isolamento por organização num AGENT compartilhado, vínculo encerrado, vocabulário/teto, sessão não corrente, AGENT não vinculado, organização suspensa, runtime sem privilégio na tabela e rotina de leitura sem sessão (`Tarantula-SERVER/tests/agent_storage.rs`); leitura tolerante do cliente (`api-client/tests/wire.rs`); WEB (`V4OverviewTest`, `v4.test.mjs`).

**Não provado / não feito.** Nada foi medido em Windows/Linux reais além do medidor injetável (o `OsSpaceMeter` já tinha prova própria em 02-T15); o estado é o da última avaliação do monitor, não uma medição ao vivo; sem alerta persistente; sem tela de detalhe de AGENT (não existe na WEB: só o card da Visão geral e o seletor da tela de logs); a tabela de `agents list` da CLI não mostra campos aninhados.

### Revisão do Sênior: ressalvas aplicadas (mesma branch)

- **M1 (frequência).** O quadro que só leva o estado obedece ao mesmo portão de 21 s do lote de log: `log_shipper::ship_at` consulta `last_ship_unix_ms` (`storage_due`) e o grava ao enviar só o estado. Um fluxo retido por terminal, que repete a chamada a cada `sync_interval`, produz no máximo ceil(tempo / 21 s) quadros (teste: 100 repetições de 1 s = 5 quadros; relógio que volta não silencia o estado). Quando há log, o estado vai no mesmo quadro do lote, já limitado.
- **M2 (numeração).** A migração passou de 0590 para **0610** (a main trouxe 0600-0602); a linha está no fim de `migrations.sha256`, depois da 0602.
- **B1 (sem medição).** Sem guarda de volume (`storage_guard()` vazio) não sai estado; com falha de medição o AGENT relata `full` e `free_mib = 0`, nunca o último valor conhecido.
- **B3 (recusa contada).** Um estado recusado pelo SERVER (fora do vocabulário ou acima do teto) conta em `rejected_batches` (`count_rejected`), como um lote de log recusado.

## Dívidas (FIM-B)

- Alerta persistente/notificável de "AGENT com armazenamento cheio" (ver Alerta acima).
- **B2 e B4** (ressalvas do Sênior): adiadas por decisão do Gerente, só registradas aqui. O texto das duas não constava do pedido de correção; o Gerente complementa o enunciado ao integrar.
- Estado é o da última avaliação do monitor, não medição ao vivo; sem prova em plataforma da matriz real.

**Pontos sensíveis para o Sênior.** `Tarantula-SERVER/migrations/0610_agent_storage_state.sql` (política só do dono; `agent_storage_report`: portão, validação, suspensa; `agent_storage_states`: `agent_admin_access` e `binding.status = 'active'`); `Tarantula-SERVER/src/agent_logs.rs` `record_storage`; `Tarantula-SERVER/src/agents.rs` `log_step` (a saída antecipada com `payload` vazio); `Tarantula-SERVER/src/agent_admin.rs` `fetch_storage`; `Tarantula-SERVER/protocol/agent_session.proto` (`LogBatch.storage = 3`); `Tarantula-AGENT/src/storage_guard.rs` `report`.
