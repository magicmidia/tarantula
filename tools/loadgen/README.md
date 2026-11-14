# tools/loadgen (07-T8)

Gerador de carga: frota virtual de AGENTs que fala o protocolo real (gRPC/mTLS) com um SERVER real e descartável em loopback. Contrato, perfis, métricas e limites: `docs/arquitetura/ond07/07-T8-carga.md`. Resultados medidos: `docs/desenvolvimento/homologacao/carga-*.md`.

```
set CARGO_TARGET_DIR=C:/tarantula-target-p2b            # slot de build da trilha
python -X utf8 tools/loadgen/run.py build               # SERVER (release), gerador e auxiliar de bootstrap
python -X utf8 tools/loadgen/run.py up                  # PostgreSQL + NATS em Podman (tarantula_load_*)
python -X utf8 tools/loadgen/run.py fleet --agents 1000 # PKI gerenciada + inscricao real + ativos + agendas (uma vez por tamanho)
python -X utf8 tools/loadgen/run.py profile escala --agents 1000
python -X utf8 tools/loadgen/run.py report              # tabela a partir de .local/loadgen/results/*.json
python -X utf8 tools/loadgen/run.py down [--tudo]        # remove contêineres, volume, frotas, PKI e a pasta privada
```

Opções de diagnóstico e A/B (PERF, 13/11/2026):

```
run.py up --pg-stat                                     # PostgreSQL com pg_stat_statements (só na criação do contêiner)
run.py profile escala --agents 5000 --fleet-agents 10000 --reuse-channel 1 --pg-stat   # grava `sql_top` (consultas de maior tempo)
run.py profile ... --sem-indice                         # remove o índice da migração 0540 do clone (reproduz o "antes")
run.py profile ... --server-exe CAMINHO.exe --server-env TARANTULA_X=valor --sufixo=-V1-r1   # A/B entre binários/ambientes
```

Rodada SCALE (14/11/2026, `docs/arquitetura/ond07/07-T8b-escala.md`):

```
LOADGEN_PREFIX=tarantula_scale_ run.py ...              # nomes dos conteineres/volume/bancos (padrao tarantula_load_): duas trilhas nao colidem no mesmo Podman
run.py fleet --agents 20000 --per-min 400000 --server-env TARANTULA_ENROLL_RATE_GLOBAL=1000000   # inscricao rapida com os limites configuraveis (etapa 1)
run.py up --pg-direto-ip auto                        # publica TAMBEM o PostgreSQL so no IP da VM do Podman, lido e validado por `wsl ... ip -4 addr show eth0` (A/B sem o wslrelay)
run.py profile escala ... --pg-direto                   # o SERVER fala com o PostgreSQL por esse IP
run.py profile escala ... --amostrar-processo wslrelay.exe   # CPU de outro processo do Windows no resultado (processo_*)
```

O resultado traz tambem, em `banco_delta`, as sessoes e o tempo ativo/ocioso em transacao do PostgreSQL e `varreduras_sequenciais` (tabelas com mais linhas lidas sem indice).

- `tarantula-loadgen` (Rust) só aceita `https://` em loopback; nada aqui fala com rede ou ativo real.
- Testes: `cargo test --release --offline --manifest-path tools/loadgen/Cargo.toml` e `python -X utf8 tools/loadgen/run.py selftest`.
- No Windows o SERVER recusa uma raiz de artefatos sob uma pasta cuja ACL herdada dá escrita a "Usuários autenticados" (como `C:\Repositórios`); o `run.py` usa `%LOCALAPPDATA%\tarantula-loadgen` (ou `LOADGEN_PRIVATE_DIR`).
- `Cargo.lock` e `target/` não são versionados (a cópia do `Cargo.lock` raiz mantém as versões do produto).
