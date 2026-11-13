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

- `tarantula-loadgen` (Rust) só aceita `https://` em loopback; nada aqui fala com rede ou ativo real.
- Testes: `cargo test --release --offline --manifest-path tools/loadgen/Cargo.toml` e `python -X utf8 tools/loadgen/run.py selftest`.
- No Windows o SERVER recusa uma raiz de artefatos sob uma pasta cuja ACL herdada dá escrita a "Usuários autenticados" (como `C:\Repositórios`); o `run.py` usa `%LOCALAPPDATA%\tarantula-loadgen` (ou `LOADGEN_PRIVATE_DIR`).
- `Cargo.lock` e `target/` não são versionados (a cópia do `Cargo.lock` raiz mantém as versões do produto).
