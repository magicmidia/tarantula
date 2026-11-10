---
name: verificar
description: Roda a bateria de verificação do Tarântula (fmt, clippy, testes, WEB) com tools/verificar.py e relata cada etapa como executada, pulada, impedida ou falha. Use depois de qualquer implementação e antes de afirmar que algo está pronto.
argument-hint: "[afetados | completo | suites a,b,c | web]  (padrão: afetados)"
---
# Verificar

O trabalho é feito pelo script determinístico `tools/verificar.py`; esta skill só o executa e relata o que ele escreveu. Não há agente: rode na sessão atual, a partir da raiz do repositório (ou do worktree). Não altere código nem teste para fazer algo passar.

Alvo: `$ARGUMENTS` (vazio = `afetados`).

| Pedido | Comando (Bash) |
|---|---|
| vazio ou `afetados` | `python -X utf8 tools/verificar.py run --afetados` |
| `completo` | `python -X utf8 tools/verificar.py run --completo` |
| `suites a,b,c` | `python -X utf8 tools/verificar.py run --suites a,b,c` (nome ou `crate/nome`) |
| `web` | `python -X utf8 tools/verificar.py run --suites web` (só pint, phpunit, test:unit, typecheck e build; `--web` acrescenta isso a qualquer modo) |

Opções: `--sem-banco` (não sobe PostgreSQL/NATS; as suítes que os exigem ficam "não executadas"), `--base REF` (padrão `main`), `--nextest` (opcional; ver QUALIDADE.md). O ambiente de banco é criado sozinho (`up` é idempotente e compartilhado entre agentes e worktrees; cada `run` usa bancos próprios e os apaga ao fim). Use `python -X utf8 tools/verificar.py status` para ver o ambiente e `down` somente para desmontá-lo.

**Relato.** Copie do terminal o resumo (`RESUMO:`), as linhas `FALHA`, `PULADA` e `IMPEDIDA`, e a duração por etapa; o detalhe está em `.local/verificar/ultimo.md` (e `.json`, `logs/`). Regras:

- `PULADA` (o teste retornou cedo, ex.: sem volume pequeno) e `IMPEDIDA` (laboratório, SNMP real, WEB sem `vendor`/`node_modules`, Podman parado) **não são aprovação**: diga que não foram executadas e o motivo. "Verde com ressalvas" não é "tudo verde".
- Falha: cite `arquivo:linha` e a primeira linha da mensagem que o script imprimiu, e o dono provável; não corrija, não enfraqueça teste, não repita até passar. Se um teste suspeitar de ser intermitente, rode-o isolado (`run --suites nome`) e registre as duas saídas, sem apagar a primeira.
- `--afetados` é um acelerador de desenvolvimento (tabela arquivo para suítes em `tools/verificar.py`, com o crate inteiro quando não há regra); o portão antes de integrar na `main` é `--completo`.
- Código de saída 0 = nada falhou; 1 = falhou; 2 = uso ou ambiente.
