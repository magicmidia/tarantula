# Revisão de segurança global, parte automatizável (07-T11)

Parte do contrato da OND-07 (roadmap 07-T11; DEC-013, 105, 126, 134). Trilha `SEC`. Resultados e achados: [seguranca-global.md](../../desenvolvimento/homologacao/seguranca-global.md). Nenhuma regra de produto mudou.

## Arquivos

| Arquivo | Papel |
|---|---|
| `Tarantula-SERVER/tests/idor_sweep.rs` | varredura IDOR gerada do OpenAPI (banco descartável, organizações A/B) |
| `Tarantula-AGENT/tests/fuzz_inputs.rs` | fuzz determinístico dos parsers de entrada (Telnet, protobuf da sessão, pacotes assinados, modelo JSON, BER) |
| `tools/secret_scan.py` | varredura de segredos do repositório versionado, com allowlist exata e `selftest` |
| `deny.toml` | política do `cargo deny check` (advisories, licenças, bans, fontes) |

## Varredura IDOR (`idor_sweep.rs`)

O conjunto de rotas vem de `protocol/admin.openapi.yaml` (leitor próprio, sem YAML). Uma rota nova com `{organizationId}` entra na varredura sozinha; o que exige decisão humana falha o teste:

* uma operação fora de `/organizations/{organizationId}` que não esteja em `global_table` (com a razão: pública, própria, filtrada, administração da instalação, sessão alheia), ou linha obsoleta da tabela;
* um parâmetro de caminho novo que não esteja em `param_table` (semeado com linha real da B, aleatório ou literal);
* uma operação nova com corpo cujo corpo `{}` receba `400` antes da autorização: acrescentar o corpo bem formado em `valid_body` (a ordem é 401, 404, 403 e só então 400; ver F1).

Provas, todas com controle positivo na mesma cena: `401` antes de tudo (sem token, forjado, malformado, sessão revogada) com o mesmo corpo para B e para organização inexistente; para administrador de A, leitor de A, quem não tem vínculo e token de serviço de A, a organização B responde `403`/`404` e **exatamente** o que uma organização inexistente responde (status, membros do Problem, cabeçalhos relevantes, tempo grosseiro); recursos reais da B (ativo, site, usuário) pelo caminho da A respondem como id inexistente e ficam intactos; administração da instalação fechada a membros; sessão alheia não é revogada. O comparador é provado contra vazamentos plantados. O token de serviço usa limitador folgado só na suíte (como `service_accounts.rs`).

Limite conhecido: o corpo das operações com corpo é bem formado e sem sentido; 32 identificadores de recurso usam só id aleatório. `an_empty_body_on_an_alien_organization_is_a_404_not_a_400` provava o achado F1 e hoje roda sem `#[ignore]` (corrigido pela trilha SECFIX).

## Fuzz (`fuzz_inputs.rs`)

Semente fixa, gerador próprio, sem crate nova, cada alvo numa thread com prazo (laço vira falha) e saída limitada. Alvos: negociação Telnet IAC (aleatório, independência do corte, fluxos gigantes, subnegociação sem fim, inundação), `AgentFrame`/`ServerFrame` (mutação, tamanhos mentirosos, 1.000.000 de grupos aninhados, UTF-8 inválido, 8 MiB de ruído), pacote de operação, autorização de terminal e envelope de escrita com **assinatura válida sobre lixo** (a verificação não protege o decodificador atrás dela) e com assinatura adulterada, modelo JSON (aninhamento de 1.000.000, string de 32 MiB, 300 mil chaves, UTF-8 inválido, 64 MiB de ruído) e BER/SNMP (comprimentos gigantes, aninhamento). BER e coletor já tinham suíte própria (`collector_snmp_fuzz.rs`, `collector_fuzz.rs`, `device-model/tests/fuzz.rs`).

## Varredura de segredos (`secret_scan.py`)

`git ls-files` (+ `--extra` para pastas construídas), arquivos compactados de um nível, binários como bytes. Regras: PEM de chave privada (com corpo, para o hash da allowlist ser exato), `APP_KEY=base64:`, URL com senha, `tsa_` + hex, JWT, chave AWS, token GitHub/Slack. A allowlist é por (caminho, regra, 16 hex do SHA-256 do trecho) com motivo; entrada obsoleta também falha. `selftest` planta cada defeito e prova que a regra o acusa e que o limpo passa.

## Correções dos achados (trilha SECFIX, 13/11/2026)

Status por achado em [seguranca-global.md](../../desenvolvimento/homologacao/seguranca-global.md). Resumo e o que mudou:

* **F1 (corrigido).** Nos 22 handlers de organização que recebiam o corpo antes da autorização, `begin` + `set_organization_context` + `authorize`/`require`/`ensure_can_manage_members` passaram a rodar **antes** de `json_body` e da validação (`sites`, `assets`, `assets_csv` (query/`mode`/corpo), `credential_profiles`, `host_keys`, `operator_grants`, `auth` (membros), `password_check`, `agent_admin`, `schedules_api`). Nada mais mudou: as mesmas validações, as mesmas respostas para quem é autorizado. A negação é `404` nas rotas por regra e `403` nas de gestão de membros (resposta já documentada: quem não administra a organização); nunca `400`. O teste ficou `an_empty_body_on_an_alien_organization_is_denied_not_a_400` (sem `#[ignore]`, com controle positivo: o administrador de A recebe o `400`). `problem_errors::json_body_failures_authenticate_first_and_are_problems_without_echo` passou a criar uma organização real em vez do id inexistente (a ordem antiga era o que ele fixava). Mutações (7, todas mortas, uma por handler: `create_site`, `update_membership`, `password_check::update_organization`, `set_limit`, `write_policy`, `replace_secret`, `import_assets`): o `400` antes da autorização voltou em cada um e o teste acusou a operação certa na lista.
* **F2 (corrigido).** `composer.lock` (só ele; `composer.json` intacto): `symfony/http-foundation`, `http-kernel`, `routing` 8.1.9 para 8.1.11; `mime` 8.1.7 para 8.1.10; arrastados pelo composer no mesmo conjunto: `error-handler` 8.1.8 para 8.1.10, `var-dumper` 8.1.9 para 8.1.10, `deprecation-contracts` e `event-dispatcher-contracts` 3.7.1 para 3.8.1, `polyfill-mbstring` 1.43.0 para 1.43.3. Só patch/minor, sem pacote novo.
* **F3 (ABERTO, parado).** Ver abaixo: sem versão de `sqlx` que aceite `libsqlite3-sys` >= 0.39.
* **F4 (corrigido).** `russh` `=0.63.3` para `=0.65.1`.
* **F5 (corrigido no que dá).** `pulldown-cmark` 0.13.4 para 0.13.6 (corrigido em >= 0.13.6; é dependência opcional de `prost-build`, fora do grafo compilado, o Cargo.lock sempre a lista); `rustix` 1.1.4 para 1.1.6 (corrigido em >= 1.1.6). `rsa` 0.10.0-rc.18: ver abaixo.
* **F6 (documentado).** `packaging/deb/web/web.env` e `packaging/oci/compose/env.example`: sem `TRUSTED_PROXIES` correto a WEB não enxerga HTTPS e o HSTS não sai. `SecurityHeaders.php` não foi tocado.
* **F7 (dívida registrada, sem código).** `POST /account/password` e `POST /account/totp` sem limite de taxa na WEB (só `POST /login` tem): recomendação, aplicar `throttle` por sessão+IP (ex.: 5/min) nas duas rotas em `routes/web.php`, ou confirmar que o limite por conta no SERVER basta; `GET /instance` legível por qualquer sessão: recomendação, manter se nome/idioma/fuso são dado de instalação (decisão de produto), senão exigir papel.

### Relatório de dependências (DEC-134)

| Pacote | De | Para | Motivo | API / o que mudou | Cadeia |
|---|---|---|---|---|---|
| `russh` (AGENT, pino `=`) | 0.63.3 | 0.65.1 | RUSTSEC-2026-0495 | a API usada (cliente SSH) compila sem alteração; o `SshTransport` ficou com 272 bytes e o clippy (`large_enum_variant`, `-D warnings`) passou a exigir `Box` na variante `Link::Ssh` de `Tarantula-AGENT/src/jobs/change.rs` (como a `Telnet` já tinha), único ajuste de código no AGENT; `generic-array` 0.14.9 deixou de ser requisito de `generic-array` 1.4.5 | nenhuma crate nova |
| `pulldown-cmark` | 0.13.4 | 0.13.6 | RUSTSEC-2026-0414 e -0433 | só lockfile (fantasma de `prost-build`) | nenhuma |
| `rustix` | 1.1.4 | 1.1.6 | RUSTSEC-2026-0486 (unsound, `xattr`) | só lockfile; `errno`, `rustix` e `tempfile` passaram a usar a `windows-sys` 0.52.0 que já estava no lock (a 0.61.2 segue nos demais) | nenhuma |
| `symfony/*` (WEB) | ver F2 | ver F2 | 7 avisos do `composer audit --locked` | patch/minor | nenhum pacote novo |

`cargo tree -d`: lido do `Cargo.lock` (HEAD contra o atual): 449 pacotes e 24 nomes com mais de uma versão, antes e depois; nenhum duplicado novo.

### Parado: F3 `libsqlite3-sys` >= 0.39.0 (RUSTSEC-2026-0459)

`sqlx` 0.9.0 é a última versão publicada (`cargo info sqlx` em 13/11/2026) e o `sqlx-sqlite` 0.9.0 declara `libsqlite3-sys = ">=0.30.1, <0.38.0"`, logo o lock não chega a 0.39 sem sair do `sqlx` publicado. Opções para o Gerente: (a) esperar o `sqlx` que aceite 0.39 e aceitar o aviso no `deny.toml` enquanto isso (exposição: processo que abre um SQLite do AGENT com `-wal` de outra origem; vetor local, o arquivo é do próprio AGENT; entrada de `ignore` pronta: `{ id = "RUSTSEC-2026-0459", reason = "aceito ate o sqlx publicar versao com libsqlite3-sys >= 0.39; vetor local no SQLite do proprio AGENT" }`); (b) `[patch.crates-io]` com cópia local do `sqlx-sqlite` com o limite relaxado (código de terceiro versionado: mudança de arquitetura, não feita); (c) SQLite do sistema (`libsqlite3-sys` sem `bundled`): muda empacotamento e matriz de plataformas, não feita. Nenhuma foi aplicada: `cargo audit` e `cargo deny check advisories` seguem acusando só este.

### `rsa` (RUSTSEC-2023-0071) segue aceito

`deny.toml` o ignora; `cargo audit` o lista porque não lê o `deny.toml`. Fato novo: existe `rsa` 0.10.0 estável (a versão "corrigida" do aviso, já que 0.10.0-rc.18 é menor que 0.10.0 na ordem semver), mas `russh` 0.65.1 (e 0.63.3) fixa `rsa = "=0.10.0-rc.18"`, então o lock não pode subir; reavaliar quando o `russh` publicar contra `rsa` 0.10.0. A aceitação: `docs/desenvolvimento/ond06-verificacao.md` (item 14) registra "só `RUSTSEC-2023-0071` (`rsa`, já aceito)" e `docs/STATUS-IMPLEMENTACAO.md` (OND-03) lista a decisão de cripto como pendente do responsável: **pedir confirmação formal do responsável** (mitigação em vigor: chave RSA de cliente recusada por padrão, `agent-ssh.md` §5).

## Dívidas e decisões

F3 (abrir caminho para `libsqlite3-sys` >= 0.39), F7 (limite de taxa em `/account/*`, escopo de `GET /instance`), cabeçalhos extras (`Permissions-Policy`, `Cross-Origin-Opener-Policy`) e a confirmação formal da aceitação de `rsa`; F1, F2, F4, F5 e F6 foram tratados acima. Não executado: varredura de artefatos construídos (pacotes `.deb`, imagens OCI) e execução do navegador contra os cabeçalhos.
