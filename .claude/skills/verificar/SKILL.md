---
name: verificar
description: Roda a bateria de verificação do Tarântula (formatação, lint, testes, typecheck, build) para SERVER, AGENT e/ou WEB e relata cada etapa como executada, não executada ou impedida. Use depois de qualquer implementação e antes de afirmar que algo está pronto.
argument-hint: "[server|agent|web|all]  (padrão: componentes alterados segundo git status)"
context: fork
agent: tarantula-junior
---
# Verificar

Alvo: `$ARGUMENTS` (vazio = componentes com alterações em `git status`; `server`/`agent` usam o mesmo workspace Cargo da raiz). Rode a partir da raiz do repositório, não altere código.

**Rust (SERVER/AGENT)** — nesta ordem, sem parar na primeira falha:
1. `cargo fmt --all -- --check`
2. `cargo clippy --workspace --all-targets --offline -- -D warnings`
3. `cargo test --workspace --offline --no-fail-fast`

Testes de integração com PostgreSQL só rodam se `TARANTULA_TEST_DATABASE_URL` e `TARANTULA_TEST_MIGRATION_DATABASE_URL` já apontarem para um banco **descartável em loopback**; se não estiverem definidas, não as invente nem use outro banco — marque esses testes como *não executados*. Testes gRPC/mTLS em loopback podem falhar por sandbox: reporte como *impedido* com a mensagem.

**WEB** (`Tarantula-WEB`):
1. `vendor/bin/pint --test`
2. `php artisan test`
3. `npm run typecheck`
4. `npm run build`

**Relatório** (tabela): comando → resultado literal (contagem de testes, erros) → estado `executada | não executada | impedida` → limite da conclusão. Falhas: cite arquivo:linha, trecho da saída e dono provável; não corrija, não enfraqueça teste, não repita até passar. Não concluir “tudo verde” se algo foi pulado.
