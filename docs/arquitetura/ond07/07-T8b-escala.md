# Escala: limites configuráveis e investigação da saturação a 10 000 AGENTs (07-T8b)

Parte do contrato da OND-07, continuação de [07-T8-carga.md](07-T8-carga.md). **Mede; não afirma capacidade** (DEC-015): nenhum número aqui é teto, estimativa nem promessa de produto.

## Etapa 1: limites fixos em código viram configuração

Inventário (código lido em 14/11/2026): o que decide o número de AGENTs e estava fixo.

| Limite | Onde estava | Agora |
|---|---|---|
| Pool de runtime (32 conexões) | literal em `main.rs` (`runtime_database`) | `TARANTULA_DB_POOL_MAX` |
| Espera por conexão do pool (3 s) | literal em `runtime_guard::open` | `TARANTULA_DB_ACQUIRE_TIMEOUT_SECONDS` |
| Inscrição: janela, global, por origem, origens acompanhadas | `EnrollLimits::default()` (`EnrollState::new`) | `TARANTULA_ENROLL_RATE_*` e `TARANTULA_ENROLL_MAX_TRACKED_ADDRESSES` |
| Inscrição: conexões simultâneas total e por origem | `ConnectionLimits::default()` | `TARANTULA_ENROLL_MAX_CONNECTIONS` e `..._PER_ADDRESS` |

Código: `Tarantula-SERVER/src/scale_limits.rs` (leitura, faixa e padrão; `from_lookup` testável sem ambiente), ligado em `main.rs` (`serve`), `runtime_guard.rs` (`connect_runtime_pool`) e `server_config.rs` (regra `scale_limits` do `config check`). Operação: [docs/operacao/escala.md](../../operacao/escala.md).

Contrato de configuração (revisão do Sênior aplicada): o limite por origem não pode superar o total (`ENROLL_RATE_PER_ADDRESS` ≤ `ENROLL_RATE_GLOBAL`; `ENROLL_MAX_CONNECTIONS_PER_ADDRESS` ≤ `ENROLL_MAX_CONNECTIONS`; recusa citando as duas variáveis, sem valor) e a espera do pool vai de 1 a 30 s (o corte de sessão do AGENT). Além dessa coerência **não há teto de taxa nem de conexões de inscrição** (teto de produto: decisão pendente); um pool acima do `max_connections` do PostgreSQL só falha em execução e pode ocupar vagas do console de recuperação (DEC-062). Variável ausente = o valor de antes; presente e fora da faixa (zero, negativo, texto, acima do teto de sanidade) = o `serve` não sobe e o `config check` acusa `scale_limits`/`bad_format`, sem imprimir o valor. Os tetos barram o absurdo (limite do PostgreSQL para o pool; descritores e memória para os contadores), não fixam capacidade.

**Considerado e deixado fixo** (não impede escalar o número de AGENTs; sem a carga o ter atingido): tetos por sessão em `agents.rs`, corpo da inscrição, prazos de handshake e de conexão, `DispatchConfig`, lote do outbox, limites do stream JetStream, `export_slots` e `MAX_SERIES` da API/observabilidade.

## Etapa 2: investigação da saturação a 10 000 AGENTs (14/11/2026)

**Medição, não capacidade** (DEC-015). Perfil, ambiente e resultado literal; nenhum número abaixo é teto, estimativa ou promessa. Todo número vem de `.local/loadgen/results/*.json` (ignorado pelo Git; o JSON guarda comando, variáveis do SERVER por **nome**, ambiente e as consultas de maior custo); o nome do arquivo tem o prefixo `20261114-`.

### Ambiente e método

| Item | Valor |
|---|---|
| Host | o da 07-T8 (AMD Ryzen 9 7900X, 12 núcleos, 24 threads, 31,2 GiB, Windows 11 Pro 10.0.26300), **compartilhado com outras trilhas** (ruído não controlado); um único disco físico (NVMe, `Get-PhysicalDisk`) |
| SERVER | `tarantula-server` release nativo Windows, base git `5810aca` (etapa 1). O binário `exp-nosync` é o mesmo com **um** desvio de diagnóstico em `artifacts.rs` (pular o `fsync` do arquivo do evento se `TARANTULA_EXP_NOSYNC` existir), compilado e **revertido**: não está no Git nem no produto |
| PostgreSQL / NATS | 18.6 e 2.15.1 em Podman 6.1.0/WSL2 (`up --pg-stat --pg-direto-ip auto`), `max_connections=200`, `shared_buffers=1GB`, `fsync` e commit síncrono ligados, exceto onde a tabela diz |
| Frota | `fleet` de 10 000 e de 20 000 AGENTs, 10 organizações, 5 ativos e 5 agendas de status por AGENT, **inscrita com a etapa 1** (`--server-env TARANTULA_ENROLL_RATE_GLOBAL=1000000`): 10 000 AGENTs em 4,7 s (126 870/min, 0 falha, 0 resposta 429) e 20 000 em 9,8 s (122 319/min), contra 1 111 s e ~2 222 s com o limite fixo de 600/min da 07-T8 |
| Perfil | `escala`, `--reuse-channel 1 --pg-stat --duration-secs 90 --drain-secs 30` (mais curto que o padrão; igual ao da rodada PERF), `--amostrar-processo wslrelay.exe`; clone novo do banco da frota em cada execução, SERVER limpo, verificação ao fim |

Comandos (raiz do repositório; `LOADGEN_PREFIX=tarantula_scale_`, `LOADGEN_PRIVATE_DIR=%LOCALAPPDATA%\tarantula-scale`, `CARGO_TARGET_DIR=C:/tarantula-target-e3`): `run.py build`; `run.py up --pg-stat --pg-direto-ip auto`; `run.py fleet --agents N --orgs 10 --assets-per-agent 5 --per-min 200000 --server-env TARANTULA_ENROLL_RATE_GLOBAL=1000000`; `run.py profile escala --agents N --fleet-agents N --reuse-channel 1 --pg-stat --duration-secs 90 --drain-secs 30 --amostrar-processo wslrelay.exe [--pg-direto] [--server-env ...] [--server-exe ...]`; `run.py down`. Ferramenta nova em `tools/loadgen/run.py`: `LOADGEN_PREFIX`, `up --pg-direto-ip`, `profile --pg-direto`, `--amostrar-processo`, `fleet --server-env`, contadores de tempo de sessão do PostgreSQL e `varreduras_sequenciais` no resultado.

### Hipóteses e o que a medição disse

| Hipótese | Medição | Veredicto |
|---|---|---|
| Pool de 32 conexões | pool de 128 (`TARANTULA_DB_POOL_MAX`) no caminho direto: erros de sessão 461 e 125, contra 0 a 1 623 com pool 32 (n = 4); evento→recibo p50 1 360 e 1 418 ms, contra 711 a 1 659 ms | **Não é a causa** (sem ganho; as faixas se sobrepõem) |
| Espera de 3 s pelo pool | 30 s (`TARANTULA_DB_ACQUIRE_TIMEOUT_SECONDS`): 0 erro, mas evento→recibo p50 de 3 765 ms e sessão p50 de 18 878 ms (n = 1) | **Só troca erro por fila**: o limite é de vazão, não da espera configurada |
| Varredura sequencial / índice | maior `seq_tup_read` por execução: 200 000 linhas em 20 varreduras de `agent_organization_bindings`, contra ~1 060 000 leituras por índice; consultas quentes de 0,45 a 2,3 ms em média (`pg_stat_statements`) | **Descartada** (as migrações 0540/0541 valem) |
| Fila do despachante | o perfil `escala` não cria jobs; o `JobPoll` tem a latência do evento (1 552 contra 1 548 ms no `B` de 1ª execução): espera o mesmo recurso | **Não exercitada**; sem indício de que seja a fila |
| Descritores | `handles_max` do SERVER de 10 576 a 10 799 com 10 000 AGENTs (um por conexão) | **Descartada a 10k** (ver 20k abaixo) |
| Portas efêmeras | a 10k nenhuma execução acusou `AddrInUse`; a 20k sim (abaixo) | **Descartada a 10k; é o limite a 20k neste host** |
| **Relé `wslrelay.exe` (caminho Windows→VM do PostgreSQL)** | A/B do mesmo SERVER: PostgreSQL por `127.0.0.1` (relé) contra o IP da VM (`--pg-direto`). Sessões com erro **5 562 e 5 289** (relé, n = 2; 5 838 com pool 128) contra **772, 551, 1 623 e 0** (direto, n = 4); eventos confirmados 90 a 96 % (relé) contra 99,8 a 100 % (direto); CPU média do `wslrelay` de 68 a 75 % de um núcleo (máx. 123 a 135) contra 0,2 a 0,3 % | **Causa dominante medida de parte da saturação** (n = 2 a 4, host compartilhado), e do ambiente. Hipótese, não provada até a matriz P-70: um SERVER Linux ao lado do PostgreSQL não tem esse relé |
| **Durabilidade: `fsync` do arquivo do evento e do WAL** | no caminho direto: sem o `fsync` do arquivo (`exp-nosync`, n = 2) 0 e 0 erros, evento→recibo p50 de 357 e 417 ms, sessão p50 de 1 721 e 2 038 ms; PostgreSQL com `fsync=off` (n = 2) 0 e 340 erros, p50 de 105 e 1 844 ms; **os dois desligados** (n = 2) 1 e 0 erros, evento→recibo p50 de **20 e 30 ms**, sessão p50 de **112 e 161 ms** (o regime do perfil de 1 000 AGENTs), contra a linha de base direta (n = 4) com p50 de 711 a 1 659 ms e sessão p50 de 3 583 a 8 720 ms | **Causa dominante medida do resto** (n = 2 a 4, host compartilhado): a 10 000 AGENTs cada evento exige duas gravações duráveis (arquivo e WAL) e o caminho de disco deste host (NVMe único, NTFS e disco virtual da VM) eleva a latência evento→recibo e gera fila e erros de sessão com as duas; sem elas o mesmo SERVER atende o perfil sem fila |

### Resultados (execuções de 10 000 AGENTs, perfil `escala`)

| Variante | n | Sessões com erro | Eventos confirmados/criados | Evento→recibo p50 (ms) | Sessão p50 (ms) |
|---|---|---|---|---|---|
| A: PostgreSQL pelo relé | 2 | 5 562; 5 289 | 72 272/75 010; 68 223/75 010 | 2 818; 2 439 | 14 493; 11 956 |
| E: relé + pool 128 | 1 | 5 838 | 67 343/75 010 | 2 746 | 13 949 |
| B: direto (linha de base) | 4 | 772; 551; 1 623; 0 | 74 835 a 75 010 (99,8 a 100 %) | 1 548; 1 659; 835; 711 | 8 687; 8 720; 7 242; 3 583 |
| C: direto + pool 128 | 2 | 461; 125 | 75 004/75 004; 75 010/75 010 | 1 360; 1 418 | 7 461; 7 626 |
| D: direto + espera de 30 s | 1 | 0 | 74 320/74 320 | 3 765 | 18 878 |
| F: direto, sem `fsync` do arquivo (diagnóstico) | 2 | 0; 0 | 75 010/75 010 (2×) | 357; 417 | 1 721; 2 038 |
| G: direto, PostgreSQL `fsync=off` (diagnóstico) | 2 | 0; 340 | 75 010/75 010 (2×) | 105; 1 844 | 551; 7 711 |
| H: direto, os dois `fsync` desligados (diagnóstico) | 2 | 1; 0 | 75 007/75 007; 75 010/75 010 | 20; 30 | 112; 161 |

Arquivos: `20261114-*-escala-10000-<letra>-<variante>-r<k>.json`. **Limites do A/B:** n pequeno (1 a 4), host compartilhado e variância real (a linha de base direta foi de 1 623 erros a 0; G teve uma execução saudável e uma degradada), execuções de 90 s de carga e 30 s de drenagem (mais a rampa de 30 s). Leia direção e ordem de grandeza, não porcentagem. As variantes F, G e H **desligam durabilidade só para medir**: não são comportamento nem proposta de produto (o recibo continua só depois do `fsync`, DEC-014/DEC-025).

### 20 000 AGENTs: impedido neste host, por prova

Com a etapa 1 a frota de 20 000 foi inscrita em 9,8 s e provisionada em ~5 min. O perfil `escala` a 20 000 (n = 2 no caminho direto e n = 2 com os dois `fsync` desligados) **saturou nas quatro execuções** (confirmados 37 193 a 55 595 de 121 640 a 137 238; 4 251 a 5 096 erros de `connect`), **inclusive sem `fsync`**, e o SERVER nunca passou de 16 528 a 16 664 descritores. Causa provada à parte, sem o SERVER: neste Windows nenhuma combinação abriu mais de ~15 780 conexões TCP simultâneas em loopback (script descartável: 1 ou 64 endereços de origem, 1 ou 4 de destino; todas falharam com `WSAENOBUFS` perto de 15 780), isto é, o intervalo dinâmico de portas (`netsh int ipv4 show dynamicport tcp`: 16 384 portas a partir de 49152) é **do host inteiro**, não por endereço. O `--reuse-channel` mantém 20 000 conexões abertas ao mesmo tempo: não cabem. **Não alterei a configuração do sistema** (alargar o intervalo é decisão do dono da máquina). **Não provado:** onde o SERVER satura a 20 000 sem esse teto; para saber é preciso contêiner Linux (SERVER, PostgreSQL, NATS e gerador em rede própria) ou o intervalo alargado.

### O que foi corrigido no produto e o que não

- **Corrigido (etapa 1):** o limite de inscrição (600/min global) que impedia montar a frota de 20 000 em tempo razoável agora é configurável (de 1 111 s para 4,7 s a 10 000 AGENTs). Pool e espera do pool também ficam configuráveis, mas **não** mudaram a saturação: valem como decisão de operação, não como correção.
- **Não corrigido, por exigir mudança de contrato (decisão do Gerente):** o custo por evento de **uma gravação durável de arquivo mais um commit durável**. Opções, em ordem de risco crescente: (1) **operacional**: artefatos e WAL em armazenamento com `flush` barato (NVMe com proteção contra perda de energia, no Ubuntu da matriz P-70) e SERVER ao lado do PostgreSQL: não muda código e precisa ser **medido** na matriz (esta medição não vale como dimensionamento); (2) **gravação agrupada** (um segmento por organização com `fsync` por grupo de eventos, recibo só depois do grupo durável): muda o formato de artefato, a retenção por arquivo (DEC-027) e a leitura; (3) **vários eventos por quadro/transação** no protocolo: muda o contrato do recibo; (4) menos transações por sessão (cerca de 7 por sessão, 07-T8). Nenhuma foi tentada.
- **Efeito observado, não testado como causa:** com a saturação o pool recicla conexões (`pg_stat_database.sessions`: 492 numa execução com erros, 24 nas saudáveis); parece consequência dos cancelamentos por espera.

### Executado, não executado, impedido

| Item | Estado |
|---|---|
| Etapa 1 (limites configuráveis, validação, `config check`, docs, testes) com `verificar.py run --afetados --recompilar` | **Executado**: `RESUMO: VERDE COM RESSALVAS \| passou 1918, falhou 0, ignorado 2 \| puladas 7 em 3 suíte(s) \| impedidas 0 \| 1392s` (as 7 puladas são de ambiente: `TARANTULA_TEST_SMALL_VOLUME`, `TARANTULA_LAB_SIM_RUNTIME`, relógio de zona) |
| A/B 10k: relé, pool, espera, `fsync` do arquivo e do WAL | **Executado** (n = 1 a 4) |
| 20k: frota e perfil | Frota **executada**; perfil **executado e saturado**; causa a 20k = portas do host (provada fora do SERVER); capacidade a 20k **não provada** |
| Contêiner Linux com rede própria | **Não executado** (exige compilar SERVER e gerador para Linux e levar o orquestrador para dentro; segue como dívida da 07-T8) |
| Mutações das regras novas | Uma, na revisão: remover a recusa de limite por origem acima do total de taxa derruba `a_per_origin_limit_above_its_total_is_refused_and_equal_is_accepted` (arquivo restaurado e conferido). A leitura de faixa é coberta por teste de valor-limite e de recusa; o fio de `main.rs` por `config_check_and_serve_refuse_the_same_fixtures` |
| Impedido | Alargar o intervalo de portas do Windows (configuração do sistema, não autorizada) |

**Sobre o caminho do banco no A/B:** o PostgreSQL descartável foi publicado **também** no IP privado da VM do Podman (rede NAT interna do host, só esse IP, nunca `0.0.0.0`): continua sendo um banco descartável da trilha, mas não é endereço de loopback. Que só o próprio host o alcança vale no modo NAT do WSL (o desta máquina: não há `.wslconfig`); com o modo `mirrored` **não está provado**. O IP não é digitado às cegas: `run.py` o lê da VM por `wsl -d podman-machine-default -- ip -4 addr show eth0`, valida com `ipaddress` (privado, nem loopback nem não especificado) e recusa um `--pg-direto-ip` diferente. Removido no `down`.

### Revisão do Sênior (aprovado com ressalvas; aplicada em 14/11/2026)

1. `scale_limits.rs`: limite por origem acima do total (taxa e conexões) é recusado, `LimitError` citando as duas variáveis sem valor, teste de recusa e de igual aceito; espera do pool com teto de 30 s (era 600); `escala.md`, `variaveis.json` e `operacao.md` ajustados, com o registro de que não há teto de taxa/conexões além da coerência (decisão de produto pendente) e de que pool acima do `max_connections` só falha em execução e pode ocupar vagas do console de recuperação (DEC-062).
2. `run.py --pg-direto-ip`: o IP é lido da VM por `wsl -d podman-machine-default -- ip -4 addr show eth0`, validado com `ipaddress` e recusado se diferir do informado (`auto` aceito); o texto sobre o alcance só pelo host agora vale só no modo NAT.
3. Redação de "causa provada" para "causa dominante medida", "hipótese" para o SERVER Linux sem relé, "não sustenta ~833 eventos/s" removido, duração das execuções conferida (90 s + 30 s + rampa de 30 s).
4. Comentários de `main.rs` e `runtime_guard.rs` sobre "o único lugar" do pool corrigidos.

Verificação: `cargo test -p tarantula-server --lib scale_limits`: `7 passed; 0 failed`; `cargo fmt --all -- --check` e `cargo clippy -p tarantula-server --all-targets -- -D warnings` limpos; `check_docs.py`: 0 violação(ões); `run.py selftest`: ok; `verificar.py run --suites server/lib,server/doctor,server/runtime_guard`: `RESUMO: VERDE COM RESSALVAS | passou 352, falhou 0, ignorado 0 | puladas 1 em 1 suíte(s) | impedidas 0 | 205s` (a pulada é `TARANTULA_TEST_SMALL_VOLUME`).
