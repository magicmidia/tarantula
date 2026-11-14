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

Contrato de configuração: variável ausente = o valor de antes; presente e fora da faixa (zero, negativo, texto, acima do teto de sanidade) = o `serve` não sobe e o `config check` acusa `scale_limits`/`bad_format`, sem imprimir o valor. Os tetos barram o absurdo (limite do PostgreSQL para o pool; descritores e memória para os contadores), não fixam capacidade.

**Considerado e deixado fixo** (não impede escalar o número de AGENTs; sem a carga o ter atingido): tetos por sessão em `agents.rs`, corpo da inscrição, prazos de handshake e de conexão, `DispatchConfig`, lote do outbox, limites do stream JetStream, `export_slots` e `MAX_SERIES` da API/observabilidade.
