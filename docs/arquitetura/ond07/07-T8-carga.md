# Carga e escala (07-T8)

Parte do contrato da OND-07 (roadmap 3.7, linha 07-T8; laboratório L6 da seção 4). **Mede; não afirma capacidade** (DEC-015): não existe limiar de aprovação, não há estimativa inicial de volume, e nada aqui vira promessa de produto. Código: `tools/loadgen/**` (gerador Rust + orquestrador Python). Resultados com hardware, versões e comando: `docs/desenvolvimento/homologacao/carga-2026-11-13.md`.

## O que a entrega faz

Uma **frota virtual de AGENTs** que fala o protocolo real (gRPC/mTLS, `agent_session.proto` e `artifact.proto`) com um SERVER **real**, release, em loopback, sobre PostgreSQL 18.6 e NATS 2.15.1 descartáveis (Podman). Nada é simulado do lado do SERVER.

| Peça | O que é | Reuso / limite |
|---|---|---|
| `tools/loadgen/src` (`tarantula-loadgen`) | Crate Rust **fora do workspace** (`[workspace]` próprio, `Cargo.lock` copiado do raiz pelo `run.py build`, não versionado). Subcomandos `enroll` (inscrição em massa) e `run` (a frota). | **Sem dependência nova (P-01)**: só crates e versões já fixadas no `Cargo.lock` (tonic, prost, tokio, rustls, ring, serde, tokio-rustls, tokio-stream) e `tarantula-contracts` por caminho (os tipos gerados do protocolo, a mesma fonte do SERVER e do AGENT). |
| `tools/loadgen/run.py` | Orquestrador (só biblioteca padrão): `build`, `up`, `fleet`, `profile`, `report`, `down`, `selftest`. Sobe PostgreSQL/NATS (`tarantula_load_*`), cria a PKI, sobe o SERVER, provisiona a frota, roda o gerador, amostra processos e banco, injeta falhas e verifica o resultado. | Reaproveita o SQL de papéis do `verificar.py` e a cópia do `lab-helper` (bootstrap do administrador, como o aceite da OND-06). Não toca em `tarantula_lab`, `tarantula-ond01-visual-*`, `tarantula_vfy_*` nem em `tarantula-linux-target`. |

### Identidades e PKI em massa (descartáveis)

PKI **gerenciada** real (`tarantula-server pki init-root / init-intermediate / sign-intermediate / import-intermediate`) e certificado de servidor de uma CA de operador (`openssl`, 30 dias). Cada AGENT virtual: gera a própria chave P-256, envia o CSR (mesma estrutura do `csr.rs` do AGENT) ao **`POST /agent/v1/enroll` real** com um grant de uso único emitido pela API administrativa, e guarda a cadeia emitida. Ativos e agendas de status são criados pela **API REST real** (`POST .../assets`, `POST .../status-schedules`), então o pacote de operação assinado que cada AGENT recebe é o que o SERVER emite de verdade. O material (chaves, cadeias) fica em `.local/loadgen/` (ignorado pelo Git) e some no `down`.

### O ciclo do AGENT virtual (o do AGENT real)

Espelha `Tarantula-AGENT/src/runtime.rs` + `session.rs`: a cada `sync_interval` (padrão do AGENT: **30 s**) abre uma sessão **nova** (TCP + TLS 1.3 mTLS + HTTP/2), envia o `AgentHello` (referências pendentes, `packages_held`), lê `SessionAccepted` e os pacotes de operação (decodifica o corpo para tomar `binding_revision` e as agendas de status), confirma com `PackageAck`, envia os eventos pendentes **um a um esperando cada `DurableReceipt`** (parada-e-espera, teto de 30 s por sessão), pede trabalho (`JobPoll`, 1.4+) e fecha. Eventos de status saem das agendas do pacote (`TARANTULA_AGENT_STATUS_V1`); o envio de reenvio repete os **mesmos bytes** (a idempotência do SERVER depende do hash). Opções: sessão mantida aberta (`hold`, o AGENT com terminal em `standby`), evento opaco de até 64 KiB, backlog offline, tempestade de reconexão e execução de jobs de coleta (ticket, `Resume`, `Upload` em blocos, `JobFinish` com `TARANTULA_AGENT_COLLECTION_V1`) e `--reuse-channel 1` (canal reaproveitado entre ciclos para poupar as portas efêmeras do host; não mede o handshake).

**O que o gerador NÃO faz** (declarado, não escondido): não sonda nem coleta de equipamento (o status e a configuração são sintéticos); não tem spool SQLite, relógio confiável, renovação de certificado nem terminal; **não verifica a assinatura Ed25519 do pacote** (o AGENT real verifica; o gerador confia no SERVER do laboratório); não envia `Heartbeat` (o AGENT real também não o usa nas sessões de sincronização); descarta, contando, um evento rejeitado de forma definitiva (o AGENT real ficaria parado nele; nos perfis medidos o contador é verificado igual a zero).

## Perfis (o que cada um mede e o que verifica)

Todos usam o mesmo ambiente; cada execução clona o banco da frota (`CREATE DATABASE ... TEMPLATE`), sobe o SERVER limpo, roda o gerador, mede e **verifica**. Parâmetros por padrão em `PERFIS` do `run.py`; o comando exato de cada execução fica no resultado.

| Perfil | Pergunta | Parâmetros-chave | Verificação (falha = saída 1) |
|---|---|---|---|
| Funcional (`funcional`) | A frota inteira sincroniza ponta a ponta? | sync 15 s, status a cada 10 s, 60 s + drenagem | todo evento recebe recibo; recibos no banco = confirmados; nenhuma sessão falha; **todo ativo reflete o status observado** |
| Escala central (`escala`) | Como o SERVER se comporta com N AGENTs em ciclo de 30 s? | N = 1k/5k/10k/20k, 5 ativos por AGENT, status a cada 60 s | idem (sem o item dos ativos) |
| Escala com fluxo aberto (`escala-aberta`) | E com N sessões abertas ao mesmo tempo? | `hold` de 25 s por sessão | idem |
| Dados (`dados`) | Quanto custa o resultado grande pelo evento? | evento opaco de 50 KiB por AGENT a cada 60 s (teto do evento: 64 KiB) | idem |
| Dados por artefato (`dados-artefato`) | E o canal de artefatos (250 KiB e 2 MiB por representação)? | job de coleta aceito pela API real, 3 representações por job | todo job `completed`; uma versão de configuração por job; todo envio confirmado |
| Cadência (`cadencia-1min`, `cadencia-5min`) | Status a cada 1 min e a cada 5 min por ativo | `status-interval-secs` 60 / 300 | idem |
| Offline (`offline`) | O reenvio acumulado após a reconexão perde ou duplica? | 60 s isolados, 200 eventos acumulados por AGENT | idem, com o backlog drenado até zero |
| Reconexão em massa (`reconexao`) | Todos os AGENTs abrem sessão no mesmo segundo | `storm-at` aos 60 s | idem |
| Falha e recuperação (`falha`) | SERVER, PostgreSQL e NATS reiniciados | `kill` do SERVER (90 s), reinício do PostgreSQL (200 s) e do NATS (310 s) | nenhum evento perdido nem duplicado; tempo até a 1ª sessão e até 90 % da taxa anterior |

**Cadência de configuração (`cadencia-config`).** A agenda de configuração (`POST /schedules`, intervalo) chega ao AGENT no pacote assinado; o gerador, como o AGENT real, avalia o slot com a **mesma função do SERVER** (`tarantula_contracts::schedule::due`), reivindica cada ocorrência (`ScheduleOccurrenceClaim`, id determinístico), recebe o token do job adotado e envia as 3 representações. Como o intervalo mínimo é 60 s e a âncora é o instante da criação, o perfil mede o **pico do slot** (toda a frota devida ao mesmo tempo), não a carga contínua de 6 h/24 h; essa taxa é aritmética sobre o custo medido por coleta (ver os resultados).

## Métricas (e a fonte de cada uma)

| Métrica | Como é medida |
|---|---|
| Latência p50/p95/p99/máx. | Lado do gerador, amostras exatas (sem histograma aproximado) por operação: `connect` (TCP+TLS+HTTP/2), `open` (`stream_session` até `SessionAccepted`), `event_receipt` (evento enviado até o recibo durável), `job_poll`, `session` (sessão inteira), `artifact_upload`, `job_total`. O aquecimento (a rampa inicial) é descartado. |
| Vazão | Eventos confirmados / segundo e sessões / segundo (linha do tempo por segundo no resultado). |
| Erros | Contados por classe (`connect`, `open_*`, `event_rejected_*`, `job:*`...). |
| RSS e CPU do SERVER | `K32GetProcessMemoryInfo` e `GetProcessTimes` (Windows) a cada 1 s sobre o PID do SERVER; CPU em percentual de **um** núcleo (mais de 100 = vários núcleos). O gerador também é medido, para mostrar que não é o gargalo. |
| PostgreSQL / NATS | `podman stats` (CPU, memória do contêiner) e `pg_stat_activity` (conexões ativas, total) a cada ~5 s; `pg_stat_database` (delta de transações, tuplas, blocos). |
| Tamanho de tabelas e índices | `pg_total_relation_size` das 12 maiores tabelas e `pg_relation_size` dos 8 maiores índices do schema `tarantula`, ao fim da execução. |
| Tempo de recuperação | Linha do tempo do gerador contra o instante injetado pelo orquestrador: 1ª sessão OK depois do fim da falha e média de 10 s a 90 % da mediana anterior. |
| Integridade | Recibos no banco (`agent_event_receipts`) contra eventos criados e confirmados pelo gerador. |

## O que esta medição NÃO prova

- **Capacidade de produção, nem de qualquer plataforma da matriz.** SERVER nativo **Windows 11**, PostgreSQL e NATS em **Podman sobre WSL2** (VM compartilhada com outros processos do desenvolvedor), disco virtual da VM, um único host que também executa o gerador. A matriz (P-70) é Ubuntu 24.04/26.04 e Windows Server 2025 em máquinas que ainda não existem (DEC-133): **nada aqui é homologação** e nenhum número vale como dimensionamento sem repetir lá.
- **Rede real.** Tudo em loopback; sem latência, perda, NAT ou MTU. A pilha TCP do Windows loopback não é a de uma rede.
- **O AGENT real.** O gerador é um cliente do mesmo protocolo, não o binário `tarantula-agent`: não mede o custo no AGENT (SQLite, sondagem, cripto de pacote), só o do SERVER.
- **Tempo longo.** Cada perfil dura minutos; vazamento de memória, crescimento do banco por semanas e a retenção (DEC-027) não são exercitados. O ensaio de 30 dias é a 07-T10.
- **Equipamento real ou simulador.** A coleta é sintética; não há personas L3/L4 nesta tarefa.
- **Tamanhos além do alcance medido** e perfis **não executados**: ver a tabela de estado no relatório de resultados.

## Resultados, gargalos e dívidas

Números, comandos, ambiente e o que foi **executado, não executado e impedido**: `docs/desenvolvimento/homologacao/carga-2026-11-13.md`. Resumo do que muda o plano:

1. **Gargalo de produto medido e corrigido (decisão do Gerente; seção abaixo):** `operation_package_snapshot` lia `agent_status_schedules` por varredura sequencial (índice parcial inutilizável); sem o índice o SERVER colapsava a 5k AGENTs. A migração `0540` o corrige; a 5k, sobre a mesma frota, passou de 50 % dos eventos confirmados e ~12 200 sessões com erro para 100 % e 0 erro. A rodada achou e corrigiu um segundo gargalo de produto (`collection_schedule_entries`, migração `0541`, tabela abaixo). A 10k/20k o SERVER **continua saturando** por causa que a rodada PERF não provou (pool, `fsync` e CPU foram excluídos; suspeita do relé de portas entre o Windows e a VM do Podman, que um SERVER Linux não tem): ver abaixo.
2. **Limites fixos em código, sem variável de ambiente:** pool de runtime 32, `acquire_timeout` 3 s, inscrição 600/min global e 10/min por endereço. 20 000 inscrições levam >= 33 min; o PostgreSQL reiniciado derruba o SERVER (falha fechada, ~12 s depois): precisa de gerenciador de serviço.
3. **Capacidade desta máquina (sem valor de dimensionamento):** 1k saudável em tudo; 5k só com o índice (migração `0540`): saudável nas 6 execuções da rodada PERF (0 erro), mas a mesma execução sem alteração já deu 839 sessões com erro uma vez, com o host ocupado (5k fica na borda neste ambiente); 10k e 20k saturam (20k não foi repetido na rodada PERF). Nenhum 20k terminou limpo.
4. **Dívidas:** (a) perfis de 5k+ no contêiner Linux (rede própria), a pedido do Gerente por causa das portas efêmeras, e com o SERVER Linux/OCI (a rodada PERF usou o SERVER nativo Windows com `--reuse-channel 1`; ver o resultado); (b) A/B do gargalo 2: **feito** na rodada PERF; (c) cadência contínua de 6 h/24 h (só o pico foi medido); (d) AGENT real e rede real; (e) matriz de plataformas (P-70) e o ensaio de 30 dias (07-T10); (f) `--reuse-channel` não mede handshake.
5. **Falhas do próprio gerador achadas e corrigidas na trilha:** token do administrador expirava durante a inscrição longa (`fleet --retomar` e novo login); artefatos de uma execução morta contaminavam a seguinte (`EVENT_CONFLICT`); a execução em lote continuava depois de parada (processos filhos); `cpu_percent` do `podman stats` instável (CPU agora por diferença de tempo acumulado).

### Gargalos corrigidos e re-medidos (rodada PERF, 13/11/2026)

Detalhe, números, hardware, comandos e o que ficou **não executado** em `docs/desenvolvimento/homologacao/carga-2026-11-13-perf.md`. Resumo:

| Item | Estado |
|---|---|
| Gargalo 1: índice `agent_status_schedules_by_agent` (migração `0540`, `CREATE INDEX` comum: o sqlx roda a migração numa transação, onde `CONCURRENTLY` não existe) | **Corrigido e re-medido.** EXPLAIN (ANALYZE, BUFFERS) com 100 000 agendas: `Seq Scan` (11,1 ms, 2 942 buffers) para `Bitmap Index Scan` (0,035 ms, 4 buffers). Regressão de plano em `Tarantula-SERVER/tests/query_plans.rs` (o plano usa o índice; o controle sem o índice vira `Seq Scan`; mutação M1 morta). |
| Outras consultas quentes (hello, pacote, eventos, `JobPoll`, upload, `ScheduleOccurrenceClaim`) | **Segundo gargalo de produto achado e corrigido** (migração `0541`): `collection_schedule_entries` (o pacote de operação, a cada sessão de uma organização com agenda de coleta) elegia o AGENT de cada ativo agregando as agendas de status da **organização inteira**: 15,9 ms por chamada a 5 000 agendas por organização (2,1 s a 100 000, medido na CTE isolada), custo quadrático no sistema. Reescrita pelo lado do AGENT (mesma eleição, `NOT EXISTS` de rival de id menor) + índice `agent_status_schedules_by_asset`: 0,99 ms por chamada; testes de custo (linhas tocadas) e de equivalência com a eleição da 0300, 6 mutações mortas. As demais consultas vistas a 5k ficam abaixo de ~2 ms: nenhum outro índice. `JobPoll` com fila grande não foi observado. **Requer revisão do Sênior** (migração; rotina do pacote). |
| Gargalo 2: `persist_locked` síncrono, pool de 32, `acquire_timeout` de 3 s | **A/B feito** (variantes intercaladas, n = 3 a 4, mediana e faixa). Pool de 64: sem ganho (não mudado, sem variável de ambiente nova). `persist_locked` em `spawn_blocking`: ganho consistente e modesto (3 de 3 pares a 5k e a 10k; faixas se sobrepõem) e sem risco à durabilidade (o recibo continua depois do `fsync` e do commit): **adotado** em `agents.rs` (`persist_event`), com teste e mutação M3. |
| Mudanças maiores (gravar o arquivo antes da transação, lote de eventos, menos transações por sessão, pool dinâmico) | **Não feitas, para decisão do Gerente**: sem medição que as sustente ainda. |
| Re-medição 1k/5k/10k | 1k e 5k saudáveis; 10k satura. **20k não executado** (inscrição de 20 000 AGENTs ≥ 33 min pelo limite de 600/min global e 10/min por origem, que está em código e não foi mudado; a 10k já satura). |
| Contêiner Linux com rede própria | **Não executado**; é o que separaria o limite do produto do relé do ambiente (dívida). |

### Ressalvas e dívidas da revisão do Sênior (PERFFIX)

- O comentário da migração `0540` cita 899 ms (checksum: não editável). **899 ms não reproduzido; 7 a 21 ms isolado; efeito grande só sob carga** (ver `carga-2026-11-13-perf.md`, seções 2 e 8).
- Corrigido: o reaproveitamento de artefato existente agora faz `fsync` do arquivo e do diretório antes de confirmar; a estatística do volume do teste de plano é refeita depois do rollback; o resultado de `run.py` grava só os **nomes** de `--server-env`.
- **Dívida declarada:** (D3) o teste de plano usa uma cópia da forma da consulta, não a rotina real; (D5) `persist_event` clona o payload (até 64 KiB) para o `spawn_blocking`, custo não medido.

### Verificação da ferramenta e mutações

`cargo fmt --check`, `cargo clippy --release --offline -- -D warnings` e `cargo test --release --offline` do `tools/loadgen`: 11 testes passando; `run.py selftest`: ok. Mutações (8, só de predicados de segurança e regras novas; a suíte foi rodada após cada uma e o arquivo restaurado, conferido por hash): **8 mortas, 0 sobreviventes**: aceitar `http://` ou hospedeiro por prefixo (guarda de loopback), payload opaco sem a sequência e id de evento sem o índice do AGENT (idempotência do reenvio), percentil por piso e aquecimento não descartado (medida), hash declarado de outra representação (artefato) e origens repetidas (inscrição).
