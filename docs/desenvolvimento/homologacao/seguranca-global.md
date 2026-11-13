# Revisão de segurança global (07-T11), parte automatizável

Relatório de 13/11/2026, worktree `agent-a584d90352586c9af`, slot de build `e3`. Contrato e o que foi provado em [07-T11](../../arquitetura/ond07/07-T11-seguranca.md). Distingue executado, não executado e impedido; nada aqui é homologação (sem plataforma da matriz, sem laboratório). Achados são relato para decisão do Gerente: **nenhum código de produto foi alterado nesta tarefa (07-T11)**; a trilha SECFIX (13/11/2026) tratou os achados, conforme o status abaixo. A tabela de achados e a seção de execução seguem como foram registradas na 07-T11.

## Status após a trilha SECFIX (13/11/2026)

Detalhe, relatório de dependências e opções em [07-T11](../../arquitetura/ond07/07-T11-seguranca.md#correções-dos-achados-trilha-secfix-13112026).

| # | Status | O que foi feito / o que falta |
|---|---|---|
| F1 | corrigido | autorização antes do corpo nos 22 handlers; `an_empty_body_on_an_alien_organization_is_denied_not_a_400` sem `#[ignore]` (negação `404`, ou `403` nas rotas de gestão de membros; nunca `400`), com controle positivo |
| F2 | corrigido | `composer.lock`: Symfony http-foundation/http-kernel/routing 8.1.11, mime 8.1.10 (+ patch/minor do mesmo conjunto); `composer audit --locked` limpo |
| F3 | **aberto, parado** | `sqlx` 0.9.0 é o último e exige `libsqlite3-sys` < 0.38; opções (a) esperar e aceitar no `deny.toml`, (b) `[patch]` local, (c) SQLite do sistema; aguarda o Gerente |
| F4 | corrigido | `russh` `=0.65.1`; a API do cliente SSH não mudou; único ajuste: `Box` em `Link::Ssh` (`jobs/change.rs`) por causa do clippy |
| F5 | corrigido / aceito | `pulldown-cmark` 0.13.6 e `rustix` 1.1.6 no lock; `rsa` segue aceito (o `russh` fixa `=0.10.0-rc.18`; a aceitação formal do responsável a confirmar) |
| F6 | documentado | `web.env` e `env.example`: HSTS exige `TRUSTED_PROXIES` correto; `SecurityHeaders.php` não mudou |
| F7 | dívida registrada | sem código; recomendação no contrato 07-T11 |
| F8 | sem ação | allowlist do `secret_scan.py` |

## Achados (por gravidade)

| # | Gravidade | Achado | Onde / evidência | Correção sugerida |
|---|---|---|---|---|
| F1 | baixa | **Validação do corpo antes da autorização**: com corpo vazio, 22 operações de organização respondem `400 invalid_request` a qualquer sessão (membro ou não) em vez de `404`. Não é oráculo de existência (mesmo `400` para organização alheia e inexistente), mas contraria a ordem 401, 404, 403, 400 de LICOES-REVISAO #1. | 1ª execução da varredura com corpo `{}`: 66 violações (22 operações x 3 chamadores). Reproduz com `cargo test -p tarantula-server --test idor_sweep -- --ignored` (`an_empty_body_on_an_alien_organization_is_a_404_not_a_400`). Causa (inferida do comportamento, handlers não lidos um a um): a rejeição do extrator `Json<T>` acontece antes de o handler chamar `authorization::require` (`Tarantula-SERVER/src/authorization.rs:630`). | Extrair o corpo como bytes/`Result<Json>` e só validar depois de `require`; tirar o `#[ignore]` do teste. |
| F2 | média (a confirmar a aplicabilidade) | **Symfony 8.1.9 no `composer.lock`** com 6 avisos: `symfony/http-foundation` (CVE-2026-118514 HEAD x `access_control`; caminho + nome do script; atalho `private_ranges` de proxies confiáveis; URLs geradas com host do cliente), `symfony/http-kernel` v8.1.9 (CVE-2026-123339, cabeçalhos encaminhados definem host/esquema), `symfony/routing` v8.1.9 (CVE-2026-118516), `symfony/mime` v8.1.7 (CVE-2026-45070, medium). | `composer audit --locked`, saída em "Execução" abaixo. Corrigido em `>=8.1.10` (mime) e `>=8.1.11` (foundation, kernel, routing). O produto não usa `security.access_control` do Symfony (inferência, não verificada), e `TRUSTED_PROXIES` vem vazio em `packaging/deb/web/web.env:17`; os avisos de host/proxy valem quando o operador o preenche. | `composer update symfony/*` dentro do patch (decisão de dependência é do Gerente). |
| F3 | média | **`libsqlite3-sys` 0.37.0 (RUSTSEC-2026-0459, CVSS 6,8)**: SQLite embutido do AGENT (via `sqlx-sqlite`). Corrigido em `>=0.39.0`. | `cargo audit` e `cargo deny check advisories`; `cargo tree -i libsqlite3-sys`: `sqlx-sqlite` -> `sqlx` -> AGENT. | Subir `sqlx`/`libsqlite3-sys` (depende de nova versão do sqlx). |
| F4 | baixa | **`russh` 0.63.3 (RUSTSEC-2026-0495)**: servidor de agente SSH assina chaves com confirmação sem chamar `confirm`. O AGENT usa só o cliente SSH (`grep` por `keys::agent`/`russh::server` em `Tarantula-AGENT/src`: 0 usos), logo provavelmente inaplicável. Corrigido em `>=0.65.0`. | `cargo audit`; `cargo deny`. | Subir ao atualizar. |
| F5 | informativa | `pulldown-cmark` 0.13.4 (RUSTSEC-2026-0414 e -0433, CVSS 7,5) aparece no `Cargo.lock` (vem de `prost-build`), mas **não está no grafo resolvido** (`cargo tree -i pulldown-cmark`: "did not match"; `cargo deny` não o vê). Só o `cargo audit` o acusa, por ler o lockfile. `rustix` 1.1.4 (RUSTSEC-2026-0486, "unsound" só para `xattr` com buffer de tamanho zero; chega por `crossterm`/`tempfile`). `rsa` 0.10.0-rc.18 (RUSTSEC-2023-0071) segue aceito (OND-06), sem correção no upstream. | `cargo audit` (5 vulnerabilidades + 1 aviso). | Nenhuma ação imediata; reavaliar quando o lock mudar. |
| F6 | baixa/informativa | **HSTS depende de `TRUSTED_PROXIES`**: o middleware só emite `Strict-Transport-Security` se `$request->isSecure()`; o nginx do pacote fala HTTP em `127.0.0.1:8081` atrás do TLS do operador e `web.env` traz `TRUSTED_PROXIES=` vazio, então sem configurar o proxy não há HSTS (o cookie de sessão fica `Secure` por `APP_ENV=production`). Também faltam `Permissions-Policy` e `Cross-Origin-Opener-Policy`. | `Tarantula-WEB/app/Http/Middleware/SecurityHeaders.php:34-40`, `Tarantula-WEB/config/session.php` (secure, `http_only` true, `same_site` lax), `packaging/deb/web/tarantula-web.nginx`, `packaging/deb/web/web.env:17`. | Documentar a obrigatoriedade de `TRUSTED_PROXIES` no runbook do proxy TLS; decidir sobre os dois cabeçalhos. |
| F7 | informativa | `POST /account/password` e `POST /account/totp` não têm limite de taxa na WEB (só `POST /login`, 5/min por IP+usuário e 20/min por IP, `AppServiceProvider.php:111`); ficam com o SERVER (não verificado nesta tarefa). `GET /instance` é lido por qualquer sessão (nome, idioma, fuso): classificado como dado de instalação, confirmar a intenção. | `Tarantula-WEB/routes/web.php:58`; varredura `installation_administration_...` (`GET /instance` respondeu 200 a leitor e a quem não tem vínculo). | Confirmar com o Gerente. |
| F8 | informativa | 3 chaves privadas SSH reais (ed25519/RSA) versionadas como fixtures de teste: `Tarantula-AGENT/tests/ssh_support/mod.rs:207`, `Tarantula-AGENT/tests/terminal_support/mod.rs:69` e `:77`. Os comentários dos arquivos as declaram descartáveis; estão na allowlist exata do `secret_scan.py`. | `tools/secret_scan.py scan`. | Nenhuma; a allowlist acusa se o conteúdo mudar. |

**Sem achado** (com o que foi provado): nenhuma rota de organização deu acesso, diferença de status/corpo/cabeçalho ou tempo grosseiro entre organização alheia e inexistente (232 operações, 4 chamadores); nenhum recurso real da B (ativo, site, usuário) apareceu pelo caminho da A; `401` antes de tudo (sem token, token forjado, malformado, sessão revogada); sessão de outra pessoa não é revogada por `DELETE /auth/sessions/{id}` nem pela rota administrativa. Login: resposta única `401` para usuário inexistente, senha errada, conta inativa e TOTP errado, com hash de preenchimento para usuário inexistente (`Tarantula-SERVER/src/auth.rs:177-250`); contador de falhas também para usuário inexistente. CORS: não há `config/cors.php` (nenhum cabeçalho CORS emitido). Fuzz: nenhum pânico, laço ou amplificação nos alvos abaixo.

## Execução (saídas literais)

Banco: PostgreSQL descartável do `tools/verificar.py` (contêiner Podman `tarantula_vfy_*`, loopback; o script usa o próprio prefixo, não `tarantula_sec_*`; nada de `tarantula_lab`).

```
$ CARGO_TARGET_DIR=C:/tarantula-target-e3 python -X utf8 tools/verificar.py run --suites idor_sweep,agent/fuzz_inputs
[           ok] fmt  |  [           ok] clippy(agent,server)
[           ok] server/compartilhado(1)   passou 7 falhou 0 ignorado 1   (o ignorado é o teste de F1)
[           ok] agent/compartilhado(1)    passou 9 falhou 0 ignorado 0
RESUMO: VERDE | passou 16, falhou 0, ignorado 1 | puladas 0 em 0 suíte(s) | impedidas 0 | 74s
$ python -X utf8 tools/secret_scan.py selftest
selftest: OK (9 regras, controle positivo e negativo)
$ python -X utf8 tools/secret_scan.py scan
arquivos versionados lidos: 1530; achados brutos: 60; na allowlist: 60
OK: nenhum achado fora da allowlist
$ cargo audit            # cargo-audit 0.23.0, instalado com `cargo install --locked` (fora do projeto); advisory-db: 1509 avisos
error: 5 vulnerabilities found!   warning: 1 allowed warning found
  libsqlite3-sys 0.37.0 RUSTSEC-2026-0459 | pulldown-cmark 0.13.4 RUSTSEC-2026-0414, RUSTSEC-2026-0433
  rsa 0.10.0-rc.18 RUSTSEC-2023-0071       | russh 0.63.3 RUSTSEC-2026-0495 | rustix 1.1.4 RUSTSEC-2026-0486 (unsound)
$ cargo deny check       # cargo-deny 0.20.2, com o novo deny.toml
advisories FAILED, bans ok, licenses ok, sources ok     (falhas: libsqlite3-sys e russh; rsa ignorado por aceitação da OND-06)
$ composer audit --locked          -> exit 1; 6 avisos (symfony/http-foundation x4, http-kernel, mime, routing), todos em Symfony v8.1.9/8.1.7
$ npm audit --omit=dev             -> found 0 vulnerabilities
$ npm audit                        -> found 0 vulnerabilities
```

Observação sobre o `composer audit` sem `--locked`: "No installed packages found" (sem `vendor/` neste worktree); por isso o resultado vale para o `composer.lock`, não para a árvore instalada.

## Cobertura, mutações e limites

Mutações em código de produto (sempre restaurado e conferido por `sha256sum` ou `git status`; matou = a suíte falhou):

| # | Mutação | Suíte | Resultado |
|---|---|---|---|
| M1 | `set_context` grava `global_administrator=true` para todos (`Tarantula-SERVER/src/auth.rs`, bind de `global`) | `idor_sweep` | morta (3 falhas; 669 violações na varredura) |
| M2 | `GET /users/{id}` sem a guarda de administrador global (`src/users.rs:324`) | `idor_sweep` | morta (`installation_administration_...`, 3 violações) |
| M3 | `DELETE /auth/sessions/{id}` sem `user_id` no `SELECT`/`UPDATE` (`src/sessions.rs:231,248`) | `idor_sweep` | **sobreviveu** |
| M4 | `GET site` sem `organization_id` (`src/sites.rs:336`) | `idor_sweep` | **sobreviveu** |
| M5 | assinatura do pacote assinada ignorada (`Tarantula-AGENT/src/package.rs:291`) | `fuzz_inputs` | morta (`bad_signature` esperado) |
| M6 | teto da subnegociação Telnet removido (`collector/telnet.rs:229`) | `fuzz_inputs` | morta |
| M7 | regra `tsa_` do `secret_scan.py` desligada | `selftest` | morta |

M3 e M4 sobreviventes: o filtro foi removido do SQL, mas o resultado HTTP não mudou, porque a RLS força o mesmo recorte (para `sessions`, a política deixa ver só a própria linha ou global, `migrations/0001_core.sql:137`; para `sites`, o contexto da transação limita a organização, inferido de `can_access_organization`, `0001_core.sql:97-108`). É camada redundante deliberada (LICOES #14), não lacuna do teste; prová-las isoladas exigiria mutar também a política, o que é migração e fica fora desta tarefa. Controle positivo de cada varredura: planta de vazamento no comparador (`the_comparator_accuses_every_kind_of_planted_leak...`), 200 para o dono e para o global na mesma rota, e o harness do fuzz acusa um pânico e um laço plantados.

**Não coberto / limites:** (a) o IDOR por referência de objeto usa linhas reais da B só para ativo, site e usuário; os demais 32 identificadores de recurso (política, agenda, credencial, janela, etc.) usam id aleatório (o caminho da organização é varrido, mas não a pesquisa por id de outra organização), cada um coberto pela suíte do seu domínio e pela matriz `authorization_matrix.rs` (40 endpoints x 7 papéis x 6 condições); (b) o corpo das 22 operações com corpo é bem formado mas sem sentido (a resposta testada é a negação); (c) o fuzz não inclui o importador de CSV (só alcançável por HTTP com banco) nem o parser de modelo para além dos casos de tamanho/forma (o `device-model/tests/fuzz.rs` existente cobre mutação); (d) tempo é comparado em soma grosseira (limite: 4x + 40 ms por requisição), não por requisição; (e) "memória limitada" é por teto de entrada e de saída, sem medição de RSS; (f) imagens/pacotes: nenhum pacote ou imagem do Tarântula foi construído neste worktree, então a varredura de segredos cobre os `packaging/**` versionados e arquivos `.zip/.tar/.deb` dentro do repositório (nenhum), não artefatos construídos (**impedido**: exige `tools/package_deb.py`/`package_oci.py` com Podman, fora do escopo; use `secret_scan.py scan --extra <pasta>` depois de construir); (g) leitura dirigida da WEB não executou o navegador nem verificou os cabeçalhos em resposta real (só o código e os testes existentes).
