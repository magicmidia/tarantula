# Carga e escala: correção dos gargalos e re-medição (07-T8, trilha PERF, 13/11/2026)

Continuação de [carga-2026-11-13.md](carga-2026-11-13.md), que mediu o colapso do SERVER a 5 000 AGENTs e deixou "gargalos corrigidos e re-medidos" por cumprir. **Medição, não capacidade** (DEC-015; sem limiar de aprovação). Todo número vem de `.local/loadgen/results/*.json` (ignorado pelo Git; arquivo na tabela ou o prefixo da variante) ou de um comando citado; o JSON guarda o comando do gerador, a versão do binário e as variáveis de ambiente do SERVER usadas. Contrato: `docs/arquitetura/ond07/07-T8-carga.md`.

## Resumo

| Tema | Resultado |
|---|---|
| Gargalo 1 (índice das agendas de status) | **Corrigido** (migração `0540`). A 5 000 AGENTs, sobre a mesma frota: sem o índice 50 % dos eventos confirmados e ~12 200 sessões com erro; com ele 100 % e 0 erro, em todas as repetições. Teste de plano `tests/query_plans.rs`. |
| Outras consultas quentes (hello, pacote, eventos, JobPoll, upload, `ScheduleOccurrenceClaim`) | **Um segundo gargalo de produto achado e corrigido** (migração `0541`): `collection_schedule_entries` elegia o AGENT de cada ativo agregando as agendas de status da **organização inteira** a cada sessão (15,9 ms por chamada com 5 000 agendas por organização; 2,1 s com 100 000). Reescrita pelo lado do AGENT mais o índice `agent_status_schedules_by_asset`: 15,9 para 1,0 ms (seção 6). As demais consultas vistas ficam abaixo de ~2 ms (seção 2): nenhum outro índice. |
| Gargalo 2 (`persist_locked` síncrono, pool de 32, `acquire_timeout` de 3 s) | **A/B feito.** Tamanho do pool: sem ganho (não mudado). Gravação do evento em `spawn_blocking`: ganho **consistente, mas modesto** (3 de 3 pares melhores a 5k e a 10k; faixas se sobrepõem) e sem risco para a durabilidade: **adotada** (`agents.rs`). A saturação a 10 000 AGENTs **continua**; a causa não é o pool nem o `fsync` (seção 3). |
| Re-medição 1k / 5k / 10k | 1k e 5k saudáveis (0 erro); 10k satura (seção 4). 20k **não** executado (seção 5). |
| Contêiner Linux (pedido do Gerente) | **Não executado** (seção 7): perfis rodaram no SERVER nativo Windows com `--reuse-channel 1`. |

## 1. Ambiente

| Item | Valor (campo `maquina` dos JSONs) |
|---|---|
| Host | AMD Ryzen 9 7900X (12 núcleos, 24 threads), 31,2 GiB, Windows 11 Pro 10.0.26300; **compartilhado** com outras trilhas (ruído não controlado: duas execuções idênticas a 5k, sem alteração, deram 839 e 0 sessões com erro; ver 3.4) |
| SERVER | `tarantula-server` **release** nativo Windows, rustc 1.97.1, base git `e8d6772` + trabalho local. Binários: `base` (base + migração `0540`, sem código novo), `exp` (base + chaves de experimento por variável de ambiente, só nesta medição, removidas do produto) e `final` (produto entregue) |
| PostgreSQL | 18.6 em Podman 6.1.0/WSL2 (VM de 12 vCPUs, 15,5 GiB reais), `shared_buffers=1GB`, `max_connections=200`, fsync e commit síncrono **ligados** (exceto na variante diagnóstica V7), `pg_stat_statements` carregado (`up --pg-stat`; `pg_stat_statements.track = all` nas execuções com consulta interna) |
| NATS | 2.15.1 em Podman |
| Gerador | `tools/loadgen` release, `--reuse-channel 1` (um canal por AGENT, reaproveitado entre ciclos: poupa as portas efêmeras do host; **o handshake não é medido**); 10 000 AGENTs em 10 organizações, 5 ativos e 5 agendas de status por AGENT (50 000 agendas) |
| Portas efêmeras | `netstat`: 253 sockets em TIME_WAIT antes do 1º perfil e 4 285 logo depois do 1º perfil de 10k (intervalo dinâmico do Windows: 16 384). Nenhuma execução acusou `AddrInUse`. |

Frota: `python -X utf8 tools/loadgen/run.py fleet --agents 10000 --orgs 10 --assets-per-agent 5` (1 111 s de inscrição real a 540/min, 0 falha, 0 resposta 429; 100 s para 50 000 ativos e 104 s para 50 000 agendas pela API real; banco de 364,5 MiB). Perfis: `escala` (sessão a cada 30 s, status a cada 60 s por ativo), `--duration-secs 90 --drain-secs 30` (mais curtos que os 180 s do padrão, para caber as repetições), `--fleet-agents 10000`, `--reuse-channel 1`, `--pg-stat`. Cada execução clona o banco da frota, sobe o SERVER limpo e **verifica** (recibos no banco = confirmados; nenhum evento descartado; nenhuma sessão com erro).

## 2. Gargalo 1: índice de `agent_status_schedules` (migração `0540`)

**Mudança.** `Tarantula-SERVER/migrations/0540_agent_status_schedules_by_agent.sql`: `CREATE INDEX agent_status_schedules_by_agent ON tarantula.agent_status_schedules (agent_instance_id, organization_id)`. Sem `CONCURRENTLY`: o executor (sqlx) roda cada arquivo numa transação, onde `CONCURRENTLY` não existe; a construção bloqueia só a escrita da tabela (agendas mudam por ação de administrador) e leva segundos com 100 000 linhas. Nenhuma rotina foi redefinida (nada a conferir na regra 12a das lições). O índice parcial `agent_status_schedules_delivery` (0021) fica: serve a `agent_serves_asset` e aos candidatos de despacho, que só querem agendas ativas.

**EXPLAIN (ANALYZE, BUFFERS) antes e depois**, banco descartável com **100 000 agendas** (20 000 AGENTs × 5, uma organização), consulta da rotina `assigned_agent_status_schedules` para um AGENT (script de bulk `INSERT` descartável, não versionado):

| | Plano | Buffers | Tempo de execução |
|---|---|---|---|
| Sem o índice | `Seq Scan on agent_status_schedules`, `Rows Removed by Filter: 99995` | `shared hit=2942` | 11,069 ms |
| Com o índice | `Bitmap Heap Scan` + `Bitmap Index Scan on agent_status_schedules_by_agent` | `shared hit=1 read=3` | 0,035 ms |

**Tempo da rotina inteira** (`operation_package_snapshot`, `SET ROLE tarantula_runtime`, uma sessão ociosa, mesmo método da 07-T8):

| Base | Sem o índice | Com o índice |
|---|---|---|
| 100 000 agendas (scratch de 1 organização), 10 chamadas | 71,4 ms (7,1 ms/chamada) | 10,2 ms (1,0 ms/chamada) |
| 50 000 agendas (a frota de 10k, 10 organizações), 2 × 20 chamadas | 424,0 e 256,3 ms (21,2 e 12,8 ms/chamada) | 10,4 e 2,9 ms (0,52 e 0,14 ms/chamada) |

**Não reproduzido:** os 899 ms por sessão da 07-T8 (sessão sozinha, mesmo método). Aqui a rotina isolada custou 7 a 21 ms sem o índice; o efeito grande aparece **sob carga**, onde cada sessão repete a varredura e a política de linha (abaixo). Não afirmo os 899 ms.

**Efeito sob carga** (`escala`, 5 000 AGENTs da frota de 10 000, 3 repetições por variante, mediana [mín–máx]); "sem índice" é o clone com `DROP INDEX` (`--sem-indice`), isto é, o estado anterior à `0540`:

| Variante | Sessões com erro | Eventos confirmados/criados | Evento→recibo p50 | Sessão p50 | SERVER CPU (média) |
|---|---|---|---|---|---|
| Sem o índice (`V8-semindice`) | 12 227 [10 755–12 280] | 4 134 [3 467–4 449] de 8 220 (**50 %** [44–55]) | 2 631 ms | 9 986 ms | 48 % de um núcleo |
| Com o índice (`V0-base`) | **0** | 37 458 de 37 458 (**100 %**) | 18 ms [14–120] | 103 ms [79–648] | 87 % |

**Regressão de plano.** `Tarantula-SERVER/tests/query_plans.rs` (suíte `query_plans`): cria, dentro de uma transação revertida, 3 000 AGENTs × 5 agendas, atualiza as estatísticas, lê `EXPLAIN (FORMAT JSON)` da leitura por AGENT e **afirma** que o plano usa `agent_status_schedules_by_agent` e não varre a tabela; o controle positivo remove o índice na mesma transação e afirma que o plano vira `Seq Scan` (o teste sabe falhar). Mutação M1 (`DROP INDEX` no banco antes do teste): o teste falhou com `Seq Scan` (`a leitura por AGENT deve usar agent_status_schedules_by_agent`). O teste lê a **forma da consulta** da rotina, não a rotina: se a rotina mudar de forma, o teste precisa acompanhá-la.

**Outras consultas quentes.** `pg_stat_statements` (`track = all`, 5 000 AGENTs com o índice, 20 000 sessões, 37 458 eventos, `20261113-124722-escala-5000-diag.json`); tempo médio por chamada, sob carga:

| Chamadas | Total (ms) | Média (ms) | Consulta |
|---|---|---|---|
| 20 000 | 41 872 | 2,09 | `operation_package_snapshot` (inclui as duas abaixo) |
| 20 000 | 27 359 | 1,37 | `assigned_agent_status_schedules_impl` (agora pelo índice) |
| 37 458 | 23 314 | 0,62 | `apply_agent_asset_status` |
| 20 000 | 21 550 | 1,08 | `port_check_asset_addresses` |
| 20 000 | 13 420 | 0,67 | `collection_schedule_snapshot` |
| 37 458 | 15 020 | 0,40 | `commit_agent_event` |
| 20 000 | 7 073 | 0,35 | `dispatch_candidates` (JobPoll; tabela `jobs` vazia neste perfil) |
| 37 458 | 7 038 | 0,19 | `lock_agent_event` |

Nenhuma passa de ~2 ms nesse perfil e nenhuma cresce com o número de AGENTs além do que o índice corrigiu; todas usam chaves primárias/índices existentes (as consultas de `jobs` têm `jobs_dispatchable` e `jobs_by_organization_state`). **O que isto não prova:** o perfil `escala` não cria agendas de configuração nem jobs; as consultas de `JobPoll` com fila, `Upload` e `ScheduleOccurrenceClaim` foram vistas à parte no perfil `cadencia-config` (seção 6), que expôs `collection_schedule_entries` (um segundo gargalo, também corrigido). Com milhares de jobs abertos o plano de `dispatch_candidates` não foi observado.

## 3. Gargalo 2: A/B da gravação síncrona do evento e do pool

**Hipótese da 07-T8** (sem A/B): `persist_locked` (criação, escrita e `fsync` do arquivo, síncronos) roda dentro da transação e no executor assíncrono; pool de 32 conexões e `acquire_timeout` de 3 s viram `TEMPORARY`/`Unavailable` sob carga. **Variantes** (mesma máquina, mesmo banco clonado, execuções **intercaladas** por repetição para espalhar a deriva do host):

| Variante | O que muda | Binário |
|---|---|---|
| `V0-base` | nada (produto com a `0540`) | `base` |
| `V1-blocking` | `persist_locked` dentro de `tokio::task::spawn_blocking` (o recibo continua depois do `fsync` e do commit) | `exp` + `TARANTULA_EXP_BLOCKING=1` |
| `V2-pool64`, `V3-blocking-pool64` | pool de 64 conexões, sem e com `spawn_blocking` | `exp` + `TARANTULA_EXP_POOL=64` [+ `...BLOCKING=1`] |
| `V6-nosync` (diagnóstico, **não é comportamento de produto**) | `fsync` do arquivo do evento desligado | `exp` + `TARANTULA_EXP_NOSYNC=1` |
| `V7-pgfsyncoff` (diagnóstico) | PostgreSQL com `fsync=off` e `synchronous_commit=off` (`ALTER SYSTEM`, revertido) | `base` |

### 3.1 Tabela (mediana [mín–máx] sobre n repetições; `escala`, 90 s + 30 s de drenagem)

| AGENTs | Variante | n | Sessões com erro | Eventos confirmados/criados (%) | Confirmados/s | Evento→recibo p50 (ms) | Evento→recibo p95 (ms) | `open` p50 (ms) | Sessão p50 (ms) | SERVER CPU (% de 1 núcleo) | PG: conexões ociosas em transação (média) |
|---|---|---|---|---|---|---|---|---|---|---|---|
| 1 000 | V0-base | 3 | 0 | 7 525/7 525 (100) | 63 | 6 [6–6] | 45 [10–86] | 9 [9–10] | 34 [30–34] | 24 | 0,6 |
| 1 000 | V1-blocking | 3 | 0 | 7 525/7 525 (100) | 63 | 6 [6–7] | 32 [10–44] | 9 [9–10] | 32 [31–37] | 24 | 0,5 |
| 5 000 | V0-base | 3 | 0 | 37 458/37 458 (100) | 312 | 18 [14–120] | 703 [39–1 297] | 28 [23–242] | 103 [79–648] | 87 | 6,2 |
| 5 000 | V1-blocking | 3 | 0 | 37 458/37 458 (100) | 312 | **10** [9–17] | 35 [24–924] | **15** [14–25] | **53** [50–93] | 87 | **4,1** |
| 10 000 | V0-base | 4 | **12 559** [11 717–12 873] | 45 172/74 919 (**61** [58–70]) | 288 [268–350] | 2 857 | 3 021 | 5 782 | 12 863 | 157 | 10,0 |
| 10 000 | V1-blocking | 4 | **9 404** [7 849–12 657] | 51 692/75 010 (**69** [61–79]) | 334 [282–397] | 2 835 | 3 025 | 5 691 | 14 079 | 159 | 9,2 |
| 10 000 | V2-pool64 | 1 | 9 417 | 49 013/64 459 (76) | 305 | 2 917 | 3 039 | 5 738 | 13 262 | 155 | 21,1 |
| 10 000 | V3-blocking-pool64 | 1 | 11 362 | 46 461/74 833 (62) | 282 | 2 902 | 3 057 | 5 811 | 14 425 | 145 | 22,9 |
| 10 000 | V6-nosync (diag.) | 1 | 6 696 | 63 726/75 010 (85) | 425 | 2 820 | 3 017 | 5 761 | 14 142 | 155 | 8,9 |
| 10 000 | V7-pgfsyncoff (diag.) | 1 | 8 315 | 61 392/75 010 (82) | 409 | 2 745 | 3 018 | 5 809 | 14 425 | 162 | 12,1 |

Arquivos: `20261113-12*`…`14*`-`escala-<N>-<variante>-r<k>.json` em `.local/loadgen/results/`. A 4ª repetição de `V1-blocking` a 10k (`...140752...-r1`) rodou com um amostrador do `wslrelay` ao lado (leitura de CPU de um processo, sem efeito esperado). Verificações do gerador: 4/4 a 1k e 5k; a 10k as de "nenhuma sessão falhou" e de "todo evento criado recebeu recibo" **falham** (saturação), as de integridade (recibos no banco = confirmados; nenhum descartado) **passam**: nunca houve perda nem duplicata.

### 3.2 Leitura

- **1 000 AGENTs:** variantes indistinguíveis (nada satura).
- **5 000 AGENTs:** as seis execuções ficaram saudáveis (0 erro, 100 % confirmados). `V1` teve latência menor em **3 de 3 pares** (evento→recibo p50 10 contra 18 ms; `open` 15 contra 28 ms; sessão 53 contra 103 ms) e menos dispersão: a pior execução de `V0` teve p50 de sessão de 648 ms contra 93 ms. As faixas se sobrepõem (14–17 ms), então **não é diferença estatisticamente provada** com n = 3.
- **10 000 AGENTs:** todas saturam. `V1` teve menos sessões com erro em 3 de 3 pares e uma quarta execução (12 657) dentro da faixa de `V0`: mediana 9 404 contra 12 559 (-25 %), confirmados 69 % contra 61 %. Ganho consistente na direção, **modesto**, sem mudar o regime.
- **Pool de 64:** sem ganho (n = 1; as conexões extras ficam ociosas em transação: 21–23 contra 9–10). Não mudado; por isso não foi criada variável de ambiente nem regra em `server_config.rs`.
- **Sem `fsync` do arquivo** (`V6`) ou **sem `fsync` no PostgreSQL** (`V7`): 85 % e 82 % confirmados contra 61 % (n = 1 cada): cada `fsync` custa parte do tempo, nenhum dos dois desfaz a saturação.

### 3.3 O que limita a 10 000 AGENTs (hipótese, não provada)

Excluído pelas medições acima: pool (64 igual a 32), `fsync` do arquivo e do WAL (cada um tira só parte), CPU do PostgreSQL (média de 4,4 núcleos de 12 vCPUs; `pg_stat_activity` mostra poucas sessões ativas), CPU do SERVER (1,5 a 1,7 núcleo de 24 threads), CPU do gerador (48 % de um núcleo). O que sobra à vista: **12 das 32 conexões ficam "idle in transaction / ClientRead" na média** (o SERVER segura a transação enquanto espera algo que não é o PostgreSQL) e as latências travam em ~3,0 s (o `acquire_timeout`). Uma amostra de CPU do processo **`wslrelay.exe`** (o relé de portas entre o Windows e a VM do Podman, por onde passam o PostgreSQL e o NATS) durante uma execução de 10k deu 60 a 120 % de um núcleo (média ~65 % entre as amostras de 5 s), isto é, **um relé de um fio perto da saturação**; não consegui provar que seja o limite. Esse caminho (host Windows para VM) **não existe** num SERVER Linux ao lado do PostgreSQL. **Para fechar isto é preciso medir com SERVER, PostgreSQL e gerador na mesma rede Linux** (dívida, seção 7); até lá, nenhum número de 10k+ deste documento vale como capacidade do produto.

### 3.4 Variância do host

A mesma execução (5 000 AGENTs, binário `base`, sem alteração) deu **839 sessões com erro e evento→recibo p50 de 780 ms** (`20261113-124355-descartado-escala-5000-sem-track-all.json`, a 1ª do dia, com outras trilhas ativas) e, minutos depois, **0 erro e p50 de 10 ms** (`...124722-escala-5000-diag.json`). A 5k o SERVER está perto da borda em disco compartilhado; por isso a conclusão do A/B usa repetições intercaladas e relata faixas.

### 3.5 Decisão sobre o produto

**Mudado:** `Tarantula-SERVER/src/agents.rs` (`ingest_event` recebe `&Arc<ArtifactStore>`; novo `persist_event` roda `persist_locked` em `spawn_blocking` e só retorna com o arquivo durável; o recibo continua depois do `fsync` e do commit, então **nenhum evento confirmado ao AGENT pode ser perdido**). Teste: `agents::tests::the_event_artifact_is_durable_when_the_blocking_write_returns_and_keeps_its_error_kind` (artefato legível ao retornar, idempotência, conflito de origem continua `ArtifactError::Conflict`); mutação M3 (todo erro vira `Integrity`) o derruba. Janela nova e declarada: se a requisição for cancelada com a tarefa em curso, a transação (e a trava consultiva) é liberada antes de a tarefa acabar o arquivo; o resultado é o de uma queda no meio da gravação (arquivo órfão ou parcial que a tentativa seguinte verifica e substitui; no Windows, colisão com a tarefa aberta vira falha retentável).
**Não mudado, para decisão do Gerente** (maiores que o escopo; **medição que as sustenta: nenhuma ainda**): (a) gravar o arquivo **antes** de abrir a transação (reordena a trava consultiva e a prova de "sem órfão para vínculo revogado"); (b) lote de eventos por quadro/transação (mudança de protocolo e de contrato do recibo); (c) menos transações por sessão (147 603 `xact_commit` para 20 000 sessões e 37 458 eventos na execução `...124722...-diag.json`, ~7,4 por sessão); (d) pool dinâmico. Nenhuma foi tentada.

## 4. Re-medição depois das correções (binário `final`, produto entregue)

Perfil `escala` com os **parâmetros padrão** (30 s de rampa, 180 s de carga, 60 s de drenagem; os do A/B eram mais curtos), `--fleet-agents 10000 --reuse-channel 1 --pg-stat --server-exe .local/loadgen/bin/final.exe`, **uma** execução por tamanho (`.local/loadgen/results/20261113-14*-escala-<N>-F-final.json`):

| AGENTs | Sessões ok/erro | Eventos confirmados/criados | Evento→recibo p50/p95/p99 (ms) | `open` p50/p95 (ms) | Sessão p50/p95 (ms) | SERVER CPU méd./máx. (% de 1 núcleo) | SERVER RSS méd./máx. (MiB) | PG CPU méd. | Verificações |
|---|---|---|---|---|---|---|---|---|---|
| 1 000 | 7 000/0 | 15 000/15 000 | 5,8/43,8/164 | 8,8/42,6 | 32,0/217,6 | 24/87 | 75/84 | 52 % | 4/4 |
| 5 000 | 35 032/40 (0,1 %) | 75 000/75 000 | 17,2/976/1 777 | 24,6/2 828 | 94,1/6 542 | 94/194 | 198/301 | 216 % | 3/4 (as 40 sessões com erro) |
| 10 000 | 64 486/23 605 | 94 445/149 888 (**63 %**) | 2 927/3 029/3 128 | 5 815/6 007 | 14 256/23 723 | 170/374 | 574/730 | 457 % | 1/4 (**satura**) |

Comparação com a 07-T8 (mesma máquina, mesmo dia; **não é par a par**: lá a frota era de 20 000 AGENTs/100 000 agendas e sem `--reuse-channel`; aqui 10 000/50 000 e com ele):

- 1k: igual (sessão p50 32 ms, evento→recibo p50 5,8 ms; lá 32,6 e 5,8).
- 5k: 07-T8 com o produto como estava, 22 151 sessões com erro e 31 % dos eventos confirmados; com o índice só no clone, 768 sessões recusadas (2,2 %) e evento→recibo p50 de 1 285 ms. Agora (índice na migração + `spawn_blocking`): **40 sessões recusadas (0,1 %), 100 % dos eventos, p50 de 17 ms**, mas **cauda alta** (p95 976 ms): a 5k o SERVER fica na borda neste ambiente.
- 10k: 07-T8 com o índice só no clone, 63 527 de 149 908 eventos (42 %) e 34 089 sessões com erro; agora 94 445 de 149 888 (63 %) e 23 605 sessões com erro. Continua saturado. **Nunca houve perda nem duplicata**: os recibos no banco (94 546) são ≥ os confirmados no gerador (94 445); a diferença de 101 são recibos gravados cuja sessão foi cortada antes de o AGENT os ver (o AGENT reenvia o mesmo evento e o SERVER o reconhece).

## 5. 20 000 AGENTs

**Não executado.** Motivo: a frota de 20k exige ≥ 33 min de inscrição pelo limite fixo de 600/min global e 10/min por origem (`EnrollLimits::default()`, `main.rs`; não mudado, é decisão), mais ~7 min de ativos e agendas, e a 10 000 AGENTs o SERVER já satura (seção 3). O resultado esperado é o mesmo regime (o gargalo 1 foi corrigido; o limite que sobra está no caminho PostgreSQL/relé e nas ~7 transações por sessão, seção 3.5). Registrado em vez de medido.

## 6. Segundo gargalo de produto: `collection_schedule_entries` (migração `0541`)

**Como foi achado.** Perfil `cadencia-config` (300 AGENTs da frota de 10k, 5 agendas de configuração por AGENT, intervalo de 150 s; cobre `JobPoll` com jobs, `ScheduleOccurrenceClaim`, ticket, upload e `JobFinish`), com `pg_stat_statements` (`...150546-cadencia-config-300-F-final.json`). A consulta de maior custo total, **muito** acima das outras, foi `collection_schedule_snapshot`: 3 900 chamadas, 61 894 ms, **15,87 ms por chamada** (a mesma rotina custa 0,67 ms no perfil `escala`, sem agenda de configuração); dentro dela a CTE `serving` de `collection_schedule_entries`, 14,84 ms.

**Causa (código).** A rotina (última definição: 0300) elege o AGENT de cada ativo agregando **todas as agendas de status ativas da organização** (`array_agg(agent_instance_id ORDER BY agent_instance_id)[1]` por ativo, junto com identidade e vínculo de cada AGENT) e só então filtra `elected = p_agent`. Isso roda **a cada abertura de sessão** de qualquer AGENT de uma organização que tenha uma agenda de coleta: custo proporcional ao tamanho da organização por sessão, logo **quadrático** no sistema. Isolando a CTE (`EXPLAIN (ANALYZE, BUFFERS)`, como dono do esquema em contexto global, `serving.sql` descartável):

| Organização | Plano | Buffers | Tempo |
|---|---|---|---|
| 5 000 agendas de status (a frota de 10k, 10 organizações) | `Hash Join` de identidades e vínculos (1 000 AGENTs), `Index Scan` de `agent_status_schedules_delivery` por AGENT, `Sort` em memória (544 kB) e `GroupAggregate` sobre 5 000 linhas | `shared hit=7570 read=756` | 215,7 ms (execução com cache em parte frio) |
| 100 000 agendas numa só organização (20 000 AGENTs × 5) | `Seq Scan` + 2 `Index Scan` por linha + `Sort` **em disco** (6 272 kB) | `shared hit=702 948`, temp 784 lidos/1 567 escritos | **2 144,6 ms** |

Um índice sozinho não resolve (a agregação é por organização, a leitura é de todas as linhas dela). **Correção** (`Tarantula-SERVER/migrations/0541_collection_schedule_entries_by_agent.sql`): a mesma eleição **lida pelo lado do AGENT**: este AGENT serve o ativo (agenda de status ativa e não vencida, identidade e vínculo ativos) e **nenhum outro AGENT válido de id menor** o serve (`NOT EXISTS`). O resto da rotina é a 0300 (conferido por script: o corpo difere da 0300 só na CTE `serving` e na linha do `JOIN serving`; lição 12a) e as permissões não mudam (`REVOKE` repetido). Índice novo, parcial nas agendas ativas, para a procura do rival: `agent_status_schedules_by_asset (organization_id, asset_id) WHERE status = 'active'` (`CREATE INDEX` comum, como na `0540`).

**Provas** (`tests/query_plans.rs`, suíte `query_plans`, banco descartável de loopback):

- `the_collection_schedule_package_reads_the_rows_of_its_agent_not_of_the_organization`: com 3 000 AGENTs × 5 agendas numa organização, o pacote de um AGENT toca **≤ 200 linhas** de `agent_status_schedules` (instrumento: `seq_tup_read + idx_tup_fetch` de `pg_stat_xact_all_tables` na transação, que enxerga as leituras de dentro da rotina) e devolve os 5 ativos dele; o **controle positivo** roda a eleição da 0300 e o instrumento vê ≥ 15 000 linhas.
- `the_election_gives_the_same_agent_as_the_organization_wide_one_in_every_state`: seis AGENTs de id crescente e quatro ativos com identidade revogada, vínculo revogado, agenda vencida e agenda revogada: o pacote dá exatamente o resultado raciocinado à mão **e** o da eleição da 0300 para os seis AGENTs.
- Já existiam: `schedules_flow::a_schedule_goes_only_to_the_agent_elected_for_the_asset` (inclusive a troca de eleito quando o primeiro revoga a agenda).

**Mutações** (6, contra o banco de teste: o SQL mutado é aplicado e a suíte rodada; restaurado ao fim, conferido rodando a suíte de novo): M4 volta à definição da 0300 (morta pelo teste de custo, o de equivalência passa, como deve); M5 elege o MAIOR id (morta); M6 rival sem identidade ativa (morta); M7 o próprio AGENT sem identidade ativa (morta); M8 rival vencido conta (morta); M9 rival sem vínculo ativo (morta). **8 mortas, 0 sobreviventes** no total da trilha (M1 do índice da 0540, M3 do `spawn_blocking` e M4 a M9).

**Depois** (`...151945-cadencia-config-300-F-final2.json`: mesmo perfil, mesma frota, binário com a 0541 aplicada por `tarantula-server migrate`): `collection_schedule_snapshot` **0,99 ms por chamada** (3 900 chamadas, 3 857 ms no total, contra 15,87 ms e 61 894 ms), sessão p50 de 48,7 para 31,0 ms, CPU média do PostgreSQL de 60 % para 41 % de um núcleo, 3 900 sessões ok / 0 erro, 9 000 eventos 100 % confirmados. Duas verificações do perfil aparecem como `FALHOU` nas duas execuções (`todo job pedido terminou completed`, `todo envio de artefato foi confirmado`): o verificador espera **um** slot (1 500 ocorrências) e a duração padrão de 360 s com intervalo de 150 s teve **dois** (3 000 jobs, **todos `completed`**, 3 000 versões de configuração, 0 erro de envio, 589 824 000 bytes); é expectativa do verificador, não falha do SERVER (a execução da 07-T8 usou uma duração que cabia um slot).

**Limites.** Medido com 300 AGENTs; a base tinha 5 000 agendas de status por organização, não 100 000 (o EXPLAIN de 100 000 é da CTE isolada, não da rotina nova); o plano da rotina nova com 100 000 não foi medido por EXPLAIN (o teste de linhas tocadas cobre 15 000). Requer revisão do Sênior (migração; rotina do pacote de operação).

## 7. Executado, não executado, impedido e dívidas

| Item | Estado |
|---|---|
| Migração `0540` + teste de plano + EXPLAIN antes/depois (100 000 e 50 000 agendas) + efeito a 5k (3 repetições) | **Executado** |
| Migração `0541` + 2 testes + 6 mutações + medição antes/depois a 300 AGENTs | **Executado** |
| A/B do gargalo 2 a 1k (n = 3), 5k (n = 3) e 10k (n = 4 por variante principal; n = 1 nas demais) | **Executado** (n pequeno, host compartilhado) |
| `spawn_blocking` do evento: código, teste unitário, mutação | **Executado** |
| Re-medição `final` a 1k, 5k, 10k (1 execução cada, parâmetros padrão) | **Executado** |
| `python -X utf8 tools/verificar.py run --afetados --recompilar` | **Executado**: `RESUMO: VERDE COM RESSALVAS \| passou 547, falhou 0, ignorado 0 \| puladas 5 em 3 suíte(s) \| impedidas 0 \| 442s` (fmt e clippy ok; `server/compartilhado(14)` 143 testes, `query_plans` com os 3 testes; `agent/compartilhado(9)` 78 testes; as 5 puladas são de ambiente: `TARANTULA_TEST_SMALL_VOLUME`, `TARANTULA_LAB_SIM_RUNTIME`, relógio de zona). Uma execução anterior com a 0541 (escopo maior, 106 suítes) deu 1 272 passando e 2 falhas **já corrigidas**: o deadlock entre os próprios testes de `query_plans` (agora em série) e `retention::the_scheduler_applies_the_policy_by_itself_and_stops_when_asked`, que **passa sozinha** (`--suites server/retention`, 47 testes) e não toca o código alterado (instável sob a carga da suíte cheia). Uma execução sem `--recompilar` falhou 71 testes do AGENT com `VersionMissing(541)`: **uma migração nova não força a recompilação** (o `sqlx::migrate!` não rastreia arquivos novos e não há `build.rs`); depois de acrescentar migração use `--recompilar` |
| 20 000 AGENTs | **Não executado** (seção 5) |
| Contêiner Linux com rede própria (SERVER, PostgreSQL, NATS e gerador) | **Não executado**: exigiria compilar SERVER e gerador para Linux no contêiner `rust:1.97.1-bookworm` e levar a orquestração (`run.py`, que amostra o SERVER por APIs do Windows) para dentro dele; ficou como dívida. Mitigação usada: `--reuse-channel 1` (ver seção 1: 4 285 sockets em TIME_WAIT medidos após o 1º perfil de 10k, nenhum `AddrInUse` em nenhuma execução) |
| Perfis `offline`, `reconexao`, `falha`, `dados`, `dados-artefato`, `cadencia-*` a 5k+ | **Não executados** nesta rodada |
| Causa da saturação a 10k | **Não provada** (seção 3.3) |
| Cadência contínua de 6 h/24 h | **Não executada** (só o pico de slot, como na 07-T8) |
| Impedido | Nada impedido: Podman e as imagens estavam disponíveis |

**Dívidas e decisões para o Gerente.** (1) Revisão do Sênior das migrações `0540`/`0541` (a `0541` reescreve uma rotina do pacote de operação). (2) O ganho do `spawn_blocking` é consistente e modesto, não provado estatisticamente: manter ou reverter é decisão (é um helper de 30 linhas). (3) Gargalo 2: pool, `fsync` e CPU não explicam a saturação a 10k; o próximo passo é a medição em rede Linux, antes de qualquer das mudanças maiores da seção 3.5. (4) Outras rotinas por organização com padrão parecido (`agent_serves_asset`, `schedule_authorizer_may_collect`, os candidatos de despacho com fila grande) **não** foram medidas com volume: só o que o gerador exercitou. (5) Os limites de inscrição (600/min global, 10/min por origem) continuam em código; não mudados. (6) Todas as execuções do A/B rodaram com `pg_stat_statements.track = all` (mesma sobrecarga nas variantes; os números absolutos são um pouco piores que sem ele). (7) `run.py`: `--com-indice` virou `--sem-indice`; novos `--pg-stat`, `up --pg-stat`, `--server-exe`, `--server-env`, `--sufixo`; `selftest` ok.

## 8. Correções da revisão do Sênior (trilha PERFFIX, 13/11/2026)

- **Ressalva sobre a migração `0540`.** O comentário da `0540` ("Medido: 899 ms por sessão ... contra 4,8 ms") não pode ser editado (checksum, regra 12 das lições). **899 ms não reproduzido; 7 a 21 ms com a rotina isolada (seção 2); o efeito grande só aparece sob carga.** O número do comentário não é evidência deste documento.
- **Durabilidade do reaproveitamento.** `ArtifactStore::persist_inner` aceitava um arquivo já existente de conteúdo igual (réplica ou retentativa, inclusive de uma tarefa `spawn_blocking` órfã que escreveu e ainda não sincronizou) sem `fsync`; uma queda de energia nesse intervalo perderia um evento já confirmado. Agora o reaproveitamento abre o arquivo e chama `sync_all` e sincroniza o diretório antes de devolver `Ok` (teste de unidade `reusing_an_existing_artifact_syncs_it_before_confirming`, contador de sincronizações por *thread* só em `cfg(test)`; o teste falhou antes da correção, `(0, 0)` contra `(1, 1)`). No Windows o `fsync` de diretório continua sem implementação (`std` não o expõe), como já era o do caminho novo.
- **Estatística do teste de plano.** `ANALYZE` dentro da transação revertida deixa `pg_class.reltuples/relpages` do volume (15 000 agendas) no banco descartável: o `ROLLBACK` não os desfaz. `query_plans.rs` refaz o `ANALYZE` depois do rollback e afirma que `reltuples` voltou ao tamanho real (sem o `ANALYZE`, a asserção acusa `3000 estimated, 0 real`).
- **`tools/loadgen/run.py`.** O JSON de resultado gravava os **valores** de `--server-env`; agora grava só os nomes (`servidor.env_extra_nomes`, ordenados). `selftest` planta um valor secreto e exige que ele não apareça (o nome aparece: controle). Resultados antigos têm a chave `env_extra` com valores; não os republicar sem conferir.
- **Dívida declarada (itens D3 e D5 do Sênior).** (D3) O teste de plano usa uma **cópia** da forma da consulta (`schedules_of_agent`), não a rotina real: se a rotina mudar, o teste continua verde; o instrumento de linhas tocadas da `0541` chama a rotina real, o de plano não. (D5) `persist_event` (`agents.rs`) **clona o payload** para movê-lo ao `spawn_blocking` (até 64 KiB por evento); custo não medido e fora do ganho atribuído ao `spawn_blocking`.
