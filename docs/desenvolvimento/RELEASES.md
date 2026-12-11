# Versões e releases

Regra (DEC-142, decisão do responsável em 11/12/2026):

- **SemVer.** Cada **onda** fechada é uma versão menor `0.X.0`. Correções pequenas depois de uma onda são `0.X.Y` (só o último número sobe).
- **`1.0.0` só quando o responsável declarar** que o produto concluiu todo o escopo da v1. Nenhuma ferramenta, agente ou script sobe para 1.0.0 por conta própria.
- **Entre releases** a versão declarada no código é a próxima, com sufixo de desenvolvimento: `0.(X+1).0-dev` (pacote `.deb`: `0.(X+1).0~dev-1`). No fechamento da onda o sufixo sai, o commit de versão recebe a tag `v0.X.0` e a release é criada no GitHub.
- **Fonte única:** o repositório `https://github.com/magicmidia/tarantula`, branch `main`. O checkout local fica sempre alinhado com a `main` do GitHub: todo trabalho integrado na `main` local é enviado (`git push origin main`) no mesmo dia, sem reescrever histórico (`--force` proibido na `main`). Trabalho de trilha vive em branches de worktree, que não são enviadas.
- **Licença:** MIT (MagicMidia Solutions), arquivo `LICENSE` na raiz.

## Onde a versão está declarada

`version` dos `Cargo.toml` de `Tarantula-AGENT`, `Tarantula-SERVER` e `Tarantula-SERVER/crates/{api-client,cli,contracts,device-model,winsvc}` (e o `Cargo.lock`, por `cargo update -w --offline`); `Tarantula-WEB/config/app.php` (`APP_VERSION`, padrão exibido no rodapé); `packaging/deb/Containerfile` e `tools/package_deb.py` (`DEB_VERSION`).

## Releases publicadas

As ondas foram numeradas pelos marcos de STATUS do próprio projeto; a versão menor é o número da onda. As tags históricas apontam para o commit que fechou a onda. Nesses commits antigos o código ainda declarava `0.1.0`: a tag é a referência da versão, não o número dentro dos arquivos.

| Versão | Onda | Commit | Data | Conteúdo |
|---|---|---|---|---|
| v0.1.0 | 1 | `34765a6` | 23/10/2026 | OND-01 e 01R: organizações, usuários, vínculos, papéis, sessões, TOTP, recuperação de conta, inventário, sites, CSV, auditoria, CLI inicial |
| — | 2 | — | — | integrada junto com a onda 3 (não há marco próprio; sem tag) |
| v0.3.0 | 2 e 3 | `2efc271` | 26/10/2026 | OND-02 (AGENT como serviço, inscrição mTLS, autonomia offline) e base da OND-03 (modelos, credenciais, mensageria) |
| v0.4.0 | 4 | `63efc6b` | 26/10/2026 | OND-03: coleta, versionamento, diff |
| v0.5.0 | 5 | `7e1a5a9` | 27/10/2026 | OND-03: retenção, Git/S3, agendas generalizadas |
| v0.6.0 | 6 | `276b026` | 10/11/2026 | OND-04: políticas, conformidade, mudanças, alertas (contrato e núcleo) |
| v0.7.0 | 7 | `3ca3492` | 14/11/2026 | OND-04 a OND-07: conformidade e correções, descoberta, topologia, terminal, CLI/TUI completa, contas de serviço, pacotes, aceites de laboratório |
| v0.8.0 | 8 | `3051da0` | 18/11/2026 | manutenção pela WEB, 2FA opcional e obrigatório por organização, ambiente local completo, armazenamento do AGENT, porta por ativo, comando `tarantula` e guia Ubuntu 26.04 |
| v0.9.0 | 9 | `f0726f4` | 11/12/2026 | escrita no catálogo Cisco, revogação de AGENT, serviço do Windows, chaves de host SSH, estado da organização no pacote, restauração de versão, WEB de escrita, rotação de chaves, engine ID SNMPv3, alertas faltantes |
