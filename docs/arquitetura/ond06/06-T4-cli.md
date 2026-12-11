> Parte do [CONTRATO-CLI](../CONTRATO-CLI.md) (índice, matriz de permissões, regras transversais, arquivos compartilhados e perguntas abertas). Um arquivo por tarefa: trilhas paralelas editam arquivos diferentes. **Contrato (06-T1) e implementação da crate `tarantula-cli` (06-T4, ver "Implementação" no fim). Revisão do Sênior (armazenamento da credencial, segredo em `argv`): feita; correções A1–A8 na subseção "Revisão do Sênior (CLI2)" ao fim.**

## CLI `tarantula` (06-T4)

Fontes: DEC-029/033/034/046/047/048/050, ARQUITETURA ("CLI/TUI oferece login direto/segundo fator e armazenamento protegido de credencial; segredos não são argumentos de linha de comando nem saída JSON"; "Saída JSON e códigos estáveis são propostas para automação sem raspagem da TUI"), roadmap 3.6 e 5.3, [06-T3](06-T3-api-client.md) (cliente), [06-T2](06-T2-contas-de-servico.md) (token), `src/console.rs` (`Terminal`, `require_interactive`, prompt mascarado com `rpassword`), `src/collections_cli.rs`, `Tarantula-AGENT/src/key_provider.rs` (DPAPI e arquivo `0600`, o padrão a seguir). Código novo: `Tarantula-SERVER/crates/cli/**` (crate `tarantula-cli`, binário `tarantula`; dono: T4, **exceto** `src/tui/`, que é da T5). Dependências: `clap` (**nova**, Pergunta 3, relatório P-01 entregue pela T4); `rpassword =7.5.4`, `totp-rs =6.0.0`, `windows-sys =0.61.2` (Windows), `libc =0.2.190` (Unix) e o que o [api-client](06-T3-api-client.md) usa: já no lockfile.

### Princípios

- **Um binário** `tarantula` (CLI e `tarantula tui`, Pergunta 11); sem código de domínio: cada comando chama a camada `ops` (abaixo), que chama o `api-client`. A TUI ([T5](06-T5-tui.md)) usa **a mesma** `ops`: não existe segunda implementação de regra de uso por superfície.
- **Cliente puro da API comum** (regras 1 e 2 do índice): sem banco, sem fila local, sem regra de negócio. Valida só forma antes de enviar; o SERVER decide.
- **Comandos e *flags* em inglês** (como a API e o `tarantula-server`), **mensagens, ajuda e erros em português**; datas em ISO 8601 UTC com sufixo `Z` na saída (o SERVER guarda UTC).
- **Cobre toda operação da OpenAPI atual** ou tem isenção documentada ([inventário](#inventário-operação--cli--tui)); novas operações de cada onda entram pela [paridade](06-T7-paridade.md).

### Gramática

```
tarantula [GLOBAIS] <recurso> <verbo> [ARGS] [OPÇÕES]
tarantula tui [--organization ORG]
```

Recurso no plural para coleções (`assets`, `sites`, `policies`), verbos: `list`, `get`, `create`, `update` (PATCH), `replace`/`set` (PUT), `delete`/`remove`/`revoke` (conforme a API), e verbos próprios da API (`publish`, `retire`, `simulate`, `pause`, `resume`, `run`, `test`, `confirm`, `cancel`, `resolve`, `acknowledge`, `silence`…). O inventário abaixo fixa cada nome. Alias único permitido: `tarantula sync [--filter …]` ≡ `tarantula collections create --filter …` (lote por filtro, "Sincronizar tudo", roadmap 3.6); `tarantula status` é composto (instância + prontidão + agentes) e **não** é operação nova da API: chama `GET /healthz/ready` e as leituras de `status-agents`/`assets summary`.

**Comandos locais** (sem operação da API; não entram no inventário): `profile add|list|use|remove` (perfis, abaixo), `token store|forget` (guarda/apaga um token de serviço no armazenamento protegido, lendo `--token-stdin` ou `--token-file`), `doctor` (cliente: URL, TLS, relógio contra o cabeçalho `Date`, versão da API, credencial e validade; **não** é o `tarantula-server doctor` da [T6](06-T6-comandos-do-servidor.md)), `status`, `version` e `tui`.

**Globais:** `--profile NOME`; `--server URL`; `--organization ORG` (`-o`: o ID **ou** o nome exato; o nome é resolvido por `organizations list`, único sem distinção de caixa, `0042_organization_name_unique.sql`); `--output human|json|ndjson` (padrão: `human` em TTY, `json` sem TTY; `--output` explícito é a forma estável para scripts); `--pretty`; `--no-color` (e `NO_COLOR`); `--quiet`; `--timeout SEG`; `--ca-file CAMINHO`; `--yes`; `--wait` e `--wait-timeout SEG`; `--token-file CAMINHO` e `--token-stdin`; `--idempotency-key CHAVE`; `--if-match REV`; `--limit N`, `--cursor C`, `--all`, `--max-items N`; `--version`; `--help`. Sem `--debug` que imprima corpo (corpo pode ter dado de equipamento; segredo nunca).

### Credenciais, sessão e perfis

| Fonte (precedência alta → baixa) | Uso |
|---|---|
| `--token-stdin` | uma linha em stdin; **não** combina com prompt interativo na mesma execução |
| `--token-file CAMINHO` / `TARANTULA_TOKEN_FILE` | arquivo regular com o token; em Unix, **recusado** se o modo tem bits de grupo/outros, se é link simbólico ou se o dono não é o usuário (nem root: segredo montado por Kubernetes/Docker é aceito com modo 0400/0600); em Windows, **melhor esforço, sem exame de ACL** (confere só que é arquivo regular de até 64 KiB; decisão do Gerente, revisão do Sênior) |
| credencial **armazenada** do perfil | resultado de `tarantula login` (sessão humana) ou de `tarantula token store` (token de serviço) |
| (nenhuma) | sem TTY ⇒ código 4 `no_credential`, **sem perguntar**; com TTY ⇒ orienta `tarantula login` (não abre prompt sozinho) |

- **Não há variável de ambiente para o token, a senha nem o TOTP** (DEC-046/047/048/050; Pergunta 1): variável de ambiente vaza por `/proc/<pid>/environ`, por herança em processo filho e por *crash dumps*. Só `TARANTULA_TOKEN_FILE` (um **caminho**, não o segredo) e `TARANTULA_PROFILE`/`TARANTULA_SERVER`.
- **`login`** exige TTY: pede *login* (eco), *senha* (mascarada) e *código TOTP* (mascarado); chama `POST /auth/login` com `X-Client-Info`; guarda **somente o token de sessão** (nunca a senha nem o TOTP) com a origem e `expires_at` (8 h). A sessão segue a política do SERVER (15 min de inatividade, 8 h absolutas, DEC-061): comando após inatividade ⇒ `401` ⇒ código 4 com a mensagem "sessão expirada: execute `tarantula login`". `logout` chama `POST /auth/logout` e **apaga a credencial local mesmo se o SERVER não responder** (avisa). "Apaga" é remover o arquivo: **não sobrescreve** o conteúdo antes (SSD, sistema de arquivos com cópia-na-escrita e backups não garantem o apagamento físico; o token já foi revogado no SERVER pelo próprio `logout`).
- **Perfis:** arquivo não secreto `profiles.json` (`%APPDATA%\Tarantula\cli\` no Windows; `$XDG_CONFIG_HOME/tarantula/` ou `~/.config/tarantula/` em Linux), modo `0600` também (não é segredo, mas adulterar o endereço do SERVER é um vetor de desvio de token): `{"version":1,"default":"prod","profiles":{"prod":{"server":"https://…","ca_file":null,"organization":"<id>","credential_store":"dpapi|file|systemd-creds"}}}`. **A credencial armazenada leva dentro a origem para a qual foi emitida**; a CLI **recusa** enviá-la a outra origem (profile adulterado ⇒ erro, código 3, sem requisição).
- **Armazenamento protegido (P-60, provisório):**
  - **Windows:** `credentials.dat` cifrado com **DPAPI** (`CryptProtectData`, escopo `CurrentUser`, `CRYPTPROTECT_UI_FORBIDDEN`, entropia fixa do aplicativo) via `windows-sys` (a mesma crate e a mesma forma do `key_provider.rs` do AGENT). `file` não é oferecido no Windows.
  - **Linux:** `credentials.json` em diretório `0700`, criado com `O_CREAT|O_EXCL` e modo `0600` desde a criação (nunca existe com modo mais largo), **leitura recusada** se o modo/proprietário estiver fora do esperado (`credential_store_insecure`, código 4). Opcional, por perfil, `systemd-creds`: a CLI chama `systemd-creds encrypt|decrypt` **sem shell**, `env_clear`, caminho absoluto resolvido, segredo por stdin/stdout; se o perfil o escolhe e ele não existe ou falha ⇒ erro (**nunca** cai silenciosamente em arquivo).
  - macOS (futuro): como Linux. Sem serviço de chaveiro; sem crate de keyring.
  - Conteúdo apagado ao `logout`; `Debug`/`Display` redigidos; nada de segredo em log, mensagem de erro ou arquivo temporário (a escrita é *atomic replace* por rename no mesmo diretório; o temporário nasce `0600`).

### Segredos nunca em `argv`

- **Nenhum *flag* aceita o valor de senha, TOTP, segredo de credencial ou token.** Existem só os de **fonte**: `--password-stdin`, `--secret-stdin`, `--secret-file CAMINHO`, `--token-stdin`, `--token-file CAMINHO`; sem eles, o **prompt mascarado** do TTY (`rpassword`). `--*-stdin` lê **uma** linha e recusa mais de uma; `--*-file` lê arquivo regular de até 64 KiB com as mesmas verificações de permissão (Unix; no Windows, melhor esforço sem ACL, como acima).
- **Teste estático** sobre a árvore do `clap`: nenhum argumento cujo nome contenha `password`, `secret`, `token`, `totp`, `private` ou `community` pode ser um valor textual (só booleano `*-stdin` ou caminho `*-file`); a lista de exceções é vazia.
- **Teste de processo** (varredura de `ps`, T8): a CLI roda contra um SERVER de laboratório com os segredos por stdin; durante a execução um observador lê a linha de comando do processo (`/proc/<pid>/cmdline` no Linux; `Win32_Process.CommandLine` no Windows) e **não pode achar** o segredo; **controle positivo**: um processo auxiliar recebendo o mesmo segredo por argumento **é** achado pelo mesmo observador.
- O **segredo de TOTP novo** de `users create`/`account totp rotate` é **gerado no cliente** (`totp-rs`, `gen_secret`, 160 bits) e mostrado **uma vez** no TTY (segredo em base32 e URI `otpauth://`; sem QR na v1: crate nova); pede o código de confirmação ao vivo; nunca vai a arquivo nem a saída JSON.
- Operações que **devolvem** segredo (`agents enrollment-grants issue`, `service-accounts tokens issue`): em TTY, o valor aparece uma vez, com o aviso de que não será exibido de novo; sem TTY, vai para stdout **só** com `--output json` explícito ou para um arquivo novo `0600` por `--secret-out CAMINHO`, **criado com `O_EXCL` antes de enviar o pedido** (recusa o que já existe, link simbólico, diretório ou pasta sem escrita, sem enviar nada) e só escrito depois; apagado se o pedido falha. Se a gravação falha depois da emissão, o erro diz o ID para revogar (nunca o valor). Sai com um aviso em stderr. Replay (`null`) é mostrado como "o valor não pode ser exibido de novo".

### TTY × não-TTY

- Detecção por `std::io::IsTerminal` (stdin **e** stdout) para perguntar; **download e exportação decidem só pela saída padrão** (`Io::stdout_is_tty`): `assets export < /dev/null` num terminal não manda bytes crus do SERVER à tela. **Sem TTY a CLI nunca pergunta.** O que precisaria de pergunta falha com **código 11** e uma mensagem que diz o que faltou (`--yes`, `--password-stdin`…).
- **Exigem TTY (humano presente):** `login`, `account password change`, `account totp rotate`, `users create` (senha nova + TOTP novo), `changes confirm` e `changes resolve` (TOTP, confirmação contextual), `change-settings set` e `write-policy set` (TOTP), `service-accounts tokens issue` e `adopt` (TOTP). Automação **não** os faz.
- **Confirmação:** operações marcadas `confirm` no inventário pedem `[s/N]` (padrão: não) em TTY e **dispensam-na apenas com `--yes`** (ou sem TTY **com** `--yes`; sem `--yes` e sem TTY ⇒ código 11). Exceção: `changes confirm` mostra o resumo (ativo, organização, ação, origem, versão desejada, impacto: DEC-019) e exige digitar `CONFIRMAR`; **`--yes` não o dispensa**. Recusa na confirmação ⇒ código 11, nada enviado.

### Saída estável

Em `--output json` (padrão sem TTY) a saída é **um objeto JSON por chamada** em stdout e **nada mais**; mensagens para pessoas vão a stderr. Em `ndjson`, um objeto por linha. Sem cor, sem controle de terminal, UTF-8, quebras `\n`. Campos de `data` são **os do SERVER, sem renomear nem reordenar semanticamente** (a estabilidade vem da OpenAPI). Esquemas em `crates/cli/schema/*.json`, escritos à mão com o subconjunto `type`/`required`/`properties`/`enum`/`const`/`items`/`additionalProperties`, validados por um validador mínimo **de teste** (sem crate nova):

| Esquema | Quando | Forma (campos fixos) |
|---|---|---|
| `tarantula.cli.result/v1` | leitura/mutação com corpo | `{"schema":"tarantula.cli.result/v1","status":200,"data":{…},"etag":"\"3\""\|null}` |
| `tarantula.cli.list/v1` | listas | `{"schema":"…/list/v1","data":[…],"next_cursor":null\|"…","truncated":false}`; com `--all` junta as páginas; `truncated:true` e código 13 ao atingir `--max-items` (padrão 10 000, **PROVISÓRIO**) |
| `tarantula.cli.accepted/v1` | `202` | `{"schema":"…/accepted/v1","status":202,"receipt":{…},"location":"…"\|null,"final_state":null\|"…"}`; com `--wait`, `final_state` é o estado **final lido do SERVER** |
| `tarantula.cli.empty/v1` | `204` | `{"schema":"…/empty/v1","status":204}` |
| `tarantula.cli.error/v1` (**stderr** em `json`) | qualquer falha **de execução** (exceção: uso inválido, código 2, sai como texto do `clap`; item 13 abaixo) | `{"schema":"…/error/v1","exit_code":7,"status":409,"code":"…","title":"…","detail":"…","errors":{…}\|null,"retry_after_seconds":null\|N,"outcome_unknown":false,"idempotency_key":null\|"…"}`; stdout fica vazio |
| `tarantula.cli.whoami/v1` | `whoami` | `{"schema":"…/whoami/v1","kind":"session"\|"service_token","data":{…}}` (une `getCurrentIdentity` e `getOwnServiceToken`) |
| `tarantula.cli.doctor/v1` | `tarantula doctor` | `{"schema":"…/doctor/v1","checks":[{"id":"…","status":"ok"\|"warn"\|"fail"\|"skipped","detail_code":"…"}]}` |

Em `human`, tabelas e blocos de texto com **colunas fixas por comando** (documentadas em `--help`); texto vindo do SERVER passa pelo **sanitizador de terminal** (regra 9: remove ESC e C0/C1 exceto `\n`/`\t`; mostra `?`/`\uXXXX` no lugar) e o estado sai **com rótulo textual** (`[OK]`, `[ALERTA]`, `[CRIT]`, `[FALHA]`, `[INCERTO]`) além da cor (regra 10). Nunca imprime hash de conteúdo para quem não é administrador (o SERVER já omite: [OND-04](../CONTRATO-OND-04.md), regra 12; a CLI não reconstrói).

### Códigos de saída (estáveis; contrato)

| Código | Significado | Origem |
|---|---|---|
| 0 | sucesso | `2xx` (inclui `202` aceito **sem** `--wait`) |
| 1 | erro interno da CLI | bug; nunca esperado |
| 2 | uso inválido | sintaxe, argumento faltando/desconhecido (`clap`) |
| 3 | entrada recusada | `400`, `413`, `415`, `422`; também configuração local inválida (URL, perfil adulterado) |
| 4 | não autenticado | `401`; sem credencial; sessão vencida; `credential_store_insecure` |
| 5 | proibido | `403` (inclui `service_token_not_allowed`, `password_change_required`, `organization suspensa`) |
| 6 | não encontrado | `404`, `410` |
| 7 | conflito | `409`, `412`, `428` (revisão, chave de idempotência, estado) |
| 8 | limite de taxa | `429` (`Retry-After` no JSON de erro) |
| 9 | SERVER ou rede indisponível | `5xx`, DNS, TCP, TLS, tempo esgotado; `outcome_unknown` junto |
| 10 | resposta fora do contrato | `MalformedResponse`, versão principal desconhecida, `3xx`, corpo grande demais |
| 11 | interação necessária ou negada | sem TTY quando seria preciso, confirmação recusada, Ctrl-C |
| 12 | aceito mas não concluído com sucesso | `--wait`: o estado final lido foi falha/incerto/cancelado, ou o tempo esgotou |
| 13 | resultado truncado | `--all` atingiu `--max-items` |

A tabela cobre todos os `status` que a OpenAPI emite hoje (`400 401 403 404 409 410 412 413 415 422 428 429 502 503`, contados em 11/11/2026 sobre `responses`; `502` entra em 9). **Falha ambígua**: o JSON de erro leva `outcome_unknown:true` e a `idempotency_key`; **quando há chave e o comando tem `--idempotency-key`**, a pessoa repete com ela para obter o mesmo efeito; sem chave (operação idempotente por natureza) a mensagem manda consultar o recurso (`get`/`list`) antes de repetir. Teste: cada código provocado contra o SERVER real, um por linha da tabela.

### Camada `ops` e manifesto

- `crates/cli/src/ops/**`: **uma função por operação**, a mesma que a TUI chama (`ops::sites::list`, `ops::changes::confirm`…), responsável por: montar o pedido a partir de argumentos **ou** de formulário; classificar segredo/TTY/confirmação; paginação e `--all`; `--wait`; mapear `Error` do cliente em categoria de saída; **nunca** imprimir (só devolve dados). Impressão é de `cli::render`/`tui`.
- **Manifesto** `crates/cli/parity.json` (fonte única que a [T7](06-T7-paridade.md) lê): por `operationId`, `{"cli":"sites list","tui":"settings.sites:list"}` e, quando houver, `{"exempt":{"tui":"E-TUI-1"}}`; `exemptions` descreve cada código (texto, decisão, quem aprovou); `pending` lista o que o roadmap prevê e a OpenAPI ainda não tem (OND-05). Um teste **Rust** liga o manifesto ao código: toda folha do `clap` está no manifesto e todo comando do manifesto existe na árvore (nenhum comando "fantasma"); o teste equivalente da TUI está na [T5](06-T5-tui.md); o **Python** liga o manifesto à OpenAPI (T7). Duas pontas, um manifesto.

### Inventário: operação → CLI → TUI

Gerado de `protocol/admin.openapi.yaml` em 11/11/2026 (script ad hoc do autor do contrato); **a fonte passa a ser** `python -X utf8 Tarantula-SERVER/tools/check_parity.py --tabela`, que regenera o trecho entre os marcadores e `--verificar-doc` falha se este arquivo divergir ([T7](06-T7-paridade.md)). Colunas: *token* `R` = alcançável por token de serviço, o papel e o escopo decidem; `D` = fechada a token; `T` = só token ([T2](06-T2-contas-de-servico.md)). *TUI* = `tela:ação` (classes de ação em [T5](06-T5-tui.md)). Isenção `E-TUI-1`: o conteúdo é entregue como arquivo; a TUI mostra a mesma informação pela leitura paginada e a CLI faz o arquivo (**PROVISÓRIO**, Pergunta 4). As 10 últimas linhas (T2) ainda **não existem** na OpenAPI. Cada comando aceita os globais acima; os segredos seguem a seção "Segredos nunca em `argv`".

<!-- parity:begin -->
| operationId | método e rota (`/api/v1`) | CLI | TUI (tela:ação) | token | isenção |
|---|---|---|---|---|---|
| `login` | POST `/auth/login` | `tarantula login` | `auth.login:secret` | D |  |
| `changeCurrentPassword` | POST `/auth/password` | `tarantula account password change` | `settings.security:secret` | D |  |
| `rotateCurrentTotp` | POST `/auth/totp` | `tarantula account totp rotate` | `settings.security:secret` | D |  |
| `disableOwnMfa` | POST `/auth/mfa/disable` | `tarantula account mfa disable` | `settings.security:secret` | D |  |
| `enableOwnMfa` | POST `/auth/mfa/enable` | `tarantula account mfa enable` | `settings.security:secret` | D |  |
| `getCurrentIdentity` | GET `/auth/me` | `tarantula whoami` | `settings.security:view` | D |  |
| `updateOwnProfile` | PATCH `/auth/me` | `tarantula account profile update` | `settings.security:form` | D |  |
| `listOwnSessions` | GET `/auth/sessions` | `tarantula account sessions list` | `settings.security:list` | D |  |
| `revokeOtherSessions` | POST `/auth/sessions/revoke-others` | `tarantula account sessions revoke-others` | `settings.security:confirm` | D |  |
| `revokeOwnSession` | DELETE `/auth/sessions/{sessionId}` | `tarantula account sessions revoke` | `settings.security:confirm` | D |  |
| `logout` | POST `/auth/logout` | `tarantula logout` | `auth.login:confirm` | D |  |
| `listUsers` | GET `/users` | `tarantula users list` | `users.list:list` | D |  |
| `createUser` | POST `/users` | `tarantula users create` | `users.list:secret` | D |  |
| `getUser` | GET `/users/{userId}` | `tarantula users get` | `users.detail:view` | D |  |
| `updateUser` | PATCH `/users/{userId}` | `tarantula users update` | `users.detail:form` | D |  |
| `listUserMemberships` | GET `/users/{userId}/memberships` | `tarantula users memberships` | `users.detail:list` | D |  |
| `listUserSessions` | GET `/users/{userId}/sessions` | `tarantula users sessions list` | `users.detail:list` | D |  |
| `revokeUserSessions` | DELETE `/users/{userId}/sessions` | `tarantula users sessions revoke-all` | `users.detail:confirm` | D |  |
| `revokeUserSession` | DELETE `/users/{userId}/sessions/{sessionId}` | `tarantula users sessions revoke` | `users.detail:confirm` | D |  |
| `getRoleCatalog` | GET `/roles` | `tarantula roles list` | `settings.organizations:list` | D |  |
| `searchGlobal` | GET `/search` | `tarantula search` | `search:list` | D |  |
| `getInstanceSettings` | GET `/instance` | `tarantula instance get` | `settings.general:view` | D |  |
| `changeInstanceSettings` | PATCH `/instance` | `tarantula instance set` | `settings.general:form` | D |  |
| `getMaintenance` | GET `/maintenance` | `tarantula maintenance get` | `settings.general:view` | D |  |
| `changeMaintenance` | PATCH `/maintenance` | `tarantula maintenance set` | `settings.general:form` | D |  |
| `getPasswordCheckSettings` | GET `/password-check` | `tarantula password-check get` | `settings.general:view` | D |  |
| `changePasswordCheckSettings` | PATCH `/password-check` | `tarantula password-check set` | `settings.general:form` | D |  |
| `getOrganizationPasswordCheck` | GET `/o/{o}/password-check` | `tarantula organizations password-check get` | `settings.organizations:view` | R |  |
| `changeOrganizationPasswordCheck` | PATCH `/o/{o}/password-check` | `tarantula organizations password-check set` | `settings.organizations:form` | R |  |
| `getOrganizationSecondFactorPolicy` | GET `/o/{o}/second-factor-policy` | `tarantula organizations second-factor-policy get` | `settings.organizations:view` | D |  |
| `changeOrganizationSecondFactorPolicy` | PATCH `/o/{o}/second-factor-policy` | `tarantula organizations second-factor-policy set` | `settings.organizations:secret` | D |  |
| `getRecoveryMaterialState` | GET `/recovery-material` | `tarantula recovery-material status` | `settings.security:view` | D |  |
| `getRestoreHold` | GET `/restore-hold` | `tarantula restore-hold get` | `settings.general:view` | D |  |
| `releaseRestoreHold` | POST `/restore-hold/release` | `tarantula restore-hold release` | `settings.general:form` | D |  |
| `listOrganizations` | GET `/organizations` | `tarantula organizations list` | `settings.organizations:list` | D |  |
| `createOrganization` | POST `/organizations` | `tarantula organizations create` | `settings.organizations:form` | D |  |
| `getOrganization` | GET `/o/{o}` | `tarantula organizations get` | `settings.organizations:view` | R |  |
| `updateOrganization` | PATCH `/o/{o}` | `tarantula organizations update` | `settings.organizations:form` | R |  |
| `listOrganizationMemberships` | GET `/o/{o}/memberships` | `tarantula members list` | `settings.organizations:list` | R |  |
| `createOrganizationMembership` | POST `/o/{o}/memberships` | `tarantula members add` | `settings.organizations:form` | R |  |
| `updateOrganizationMembership` | PATCH `/o/{o}/memberships/{userId}` | `tarantula members update` | `settings.organizations:form` | R |  |
| `summarizeOrganizationAssets` | GET `/o/{o}/assets/summary` | `tarantula assets summary` | `overview:view` | R |  |
| `listOrganizationAssets` | GET `/o/{o}/assets` | `tarantula assets list` | `devices.list:list` | R |  |
| `createOrganizationAsset` | POST `/o/{o}/assets` | `tarantula assets create` | `devices.list:form` | R |  |
| `exportOrganizationAssets` | GET `/o/{o}/assets/export` | `tarantula assets export` | — | R | E-TUI-1 |
| `importOrganizationAssets` | POST `/o/{o}/assets/import` | `tarantula assets import` | `devices.import:doc` | R |  |
| `getOrganizationAsset` | GET `/o/{o}/assets/{assetId}` | `tarantula assets get` | `devices.detail:view` | R |  |
| `deleteOrganizationAsset` | DELETE `/o/{o}/assets/{assetId}` | `tarantula assets delete` | `devices.detail:confirm` | R |  |
| `updateOrganizationAsset` | PATCH `/o/{o}/assets/{assetId}` | `tarantula assets update` | `devices.detail:form` | R |  |
| `restoreOrganizationAsset` | POST `/o/{o}/assets/{assetId}/restore` | `tarantula assets restore` | `devices.list:confirm` | R |  |
| `listStatusSchedules` | GET `/o/{o}/status-schedules` | `tarantula status-schedules list` | `schedules.status:list` | R |  |
| `createStatusSchedule` | POST `/o/{o}/status-schedules` | `tarantula status-schedules create` | `schedules.status:form` | R |  |
| `listAgentEnrollmentGrants` | GET `/o/{o}/agent-enrollment-grants` | `tarantula agents enrollment-grants list` | `settings.agents:list` | R |  |
| `issueAgentEnrollmentGrant` | POST `/o/{o}/agent-enrollment-grants` | `tarantula agents enrollment-grants issue` | `settings.agents:secret` | R |  |
| `revokeAgentEnrollmentGrant` | DELETE `/o/{o}/agent-enrollment-grants/{grantId}` | `tarantula agents enrollment-grants revoke` | `settings.agents:confirm` | R |  |
| `listStatusAgents` | GET `/o/{o}/status-agents` | `tarantula status-agents list` | `schedules.status:list` | R |  |
| `updateStatusSchedule` | PATCH `/o/{o}/status-schedules/{scheduleId}` | `tarantula status-schedules update` | `schedules.status:form` | R |  |
| `revokeStatusSchedule` | DELETE `/o/{o}/status-schedules/{scheduleId}` | `tarantula status-schedules revoke` | `schedules.status:confirm` | R |  |
| `listMyOperatorGrants` | GET `/auth/me/grants` | `tarantula account grants` | `settings.security:list` | D |  |
| `listOperatorGrants` | GET `/o/{o}/operator-grants` | `tarantula operator-grants list` | `settings.organizations:list` | R |  |
| `createOperatorGrant` | POST `/o/{o}/operator-grants` | `tarantula operator-grants create` | `settings.organizations:form` | R |  |
| `getOperatorGrant` | GET `/o/{o}/operator-grants/{grantId}` | `tarantula operator-grants get` | `settings.organizations:view` | R |  |
| `updateOperatorGrant` | PATCH `/o/{o}/operator-grants/{grantId}` | `tarantula operator-grants update` | `settings.organizations:form` | R |  |
| `revokeOperatorGrant` | DELETE `/o/{o}/operator-grants/{grantId}` | `tarantula operator-grants revoke` | `settings.organizations:confirm` | R |  |
| `listOperatorGrantLimits` | GET `/o/{o}/operator-grant-limits` | `tarantula operator-grants limits list` | `settings.organizations:list` | R |  |
| `setOperatorGrantLimit` | PUT `/o/{o}/operator-grant-limits/{capability}` | `tarantula operator-grants limits set` | `settings.organizations:form` | R |  |
| `listSites` | GET `/o/{o}/sites` | `tarantula sites list` | `settings.sites:list` | R |  |
| `createSite` | POST `/o/{o}/sites` | `tarantula sites create` | `settings.sites:form` | R |  |
| `getSite` | GET `/o/{o}/sites/{siteId}` | `tarantula sites get` | `settings.sites:view` | R |  |
| `updateSite` | PATCH `/o/{o}/sites/{siteId}` | `tarantula sites update` | `settings.sites:form` | R |  |
| `deleteSite` | DELETE `/o/{o}/sites/{siteId}` | `tarantula sites delete` | `settings.sites:confirm` | R |  |
| `listCredentials` | GET `/o/{o}/credentials` | `tarantula credentials list` | `credentials.list:list` | R |  |
| `createCredential` | POST `/o/{o}/credentials` | `tarantula credentials create` | `credentials.list:secret` | R |  |
| `getCredential` | GET `/o/{o}/credentials/{credentialId}` | `tarantula credentials get` | `credentials.list:view` | R |  |
| `updateCredential` | PATCH `/o/{o}/credentials/{credentialId}` | `tarantula credentials update` | `credentials.list:form` | R |  |
| `deleteCredential` | DELETE `/o/{o}/credentials/{credentialId}` | `tarantula credentials delete` | `credentials.list:confirm` | R |  |
| `replaceCredentialSecret` | PUT `/o/{o}/credentials/{credentialId}/secret` | `tarantula credentials set-secret` | `credentials.list:secret` | R |  |
| `getAssetCredentials` | GET `/o/{o}/assets/{assetId}/credentials` | `tarantula assets credentials list` | `devices.credentials:list` | R |  |
| `linkAssetCredential` | POST `/o/{o}/assets/{assetId}/credentials` | `tarantula assets credentials link` | `devices.credentials:form` | R |  |
| `updateAssetCredential` | PATCH `/o/{o}/assets/{assetId}/credentials/{credentialId}` | `tarantula assets credentials update` | `devices.credentials:form` | R |  |
| `unlinkAssetCredential` | DELETE `/o/{o}/assets/{assetId}/credentials/{credentialId}` | `tarantula assets credentials unlink` | `devices.credentials:confirm` | R |  |
| `listAssetHostKeys` | GET `/o/{o}/assets/{assetId}/host-keys` | `tarantula assets host-keys list` | `devices.hostkeys:list` | R |  |
| `registerAssetHostKey` | POST `/o/{o}/assets/{assetId}/host-keys` | `tarantula assets host-keys register` | `devices.hostkeys:form` | R |  |
| `decideAssetHostKey` | PATCH `/o/{o}/assets/{assetId}/host-keys/{hostKeyId}` | `tarantula assets host-keys decide` | `devices.hostkeys:confirm` | R |  |
| `getAssetSnmpEngine` | GET `/o/{o}/assets/{assetId}/snmp-engine` | `tarantula assets snmp-engine get` | `devices.snmpengine:view` | R |  |
| `decideAssetSnmpEngine` | PATCH `/o/{o}/assets/{assetId}/snmp-engine` | `tarantula assets snmp-engine decide` | `devices.snmpengine:confirm` | R |  |
| `getAssetRestTrust` | GET `/o/{o}/assets/{assetId}/rest-trust` | `tarantula assets rest-trust get` | `devices.resttrust:view` | R |  |
| `setAssetRestTrust` | PUT `/o/{o}/assets/{assetId}/rest-trust` | `tarantula assets rest-trust set` | `devices.resttrust:doc` | R |  |
| `revokeAssetRestTrust` | DELETE `/o/{o}/assets/{assetId}/rest-trust` | `tarantula assets rest-trust revoke` | `devices.resttrust:confirm` | R |  |
| `listAgents` | GET `/o/{o}/agents` | `tarantula agents list` | `settings.agents:list` | R |  |
| `getAgent` | GET `/o/{o}/agents/{agentId}` | `tarantula agents get` | `settings.agents:view` | R |  |
| `updateAgent` | PATCH `/o/{o}/agents/{agentId}` | `tarantula agents update` | `settings.agents:form` | R |  |
| `revokeAgentBinding` | POST `/o/{o}/agents/{agentId}/revoke-binding` | `tarantula agents revoke-binding` | `settings.agents:confirm` | D |  |
| `revokeAgentIdentity` | POST `/o/{o}/agents/{agentId}/revoke-identity` | `tarantula agents revoke-identity` | `settings.agents:confirm` | D |  |
| `reconfirmAgentBinding` | POST `/o/{o}/agents/{agentId}/reconfirm-binding` | `tarantula agents reconfirm-binding` | `settings.agents:confirm` | D |  |
| `issueAgentReenrollmentGrant` | POST `/o/{o}/agents/{agentId}/reenrollment-grants` | `tarantula agents reenroll` | `settings.agents:secret` | D |  |
| `getAgentBindings` | GET `/o/{o}/agents/{agentId}/bindings` | `tarantula agents bindings` | `settings.agents:list` | R |  |
| `getAgentLogs` | GET `/o/{o}/agents/{agentId}/logs` | `tarantula agents logs show` | `alerts.agent-logs:list` | R |  |
| `downloadAgentLogs` | GET `/o/{o}/agents/{agentId}/logs/download` | `tarantula agents logs download` | — | R | E-TUI-1 |
| `listProblemReports` | GET `/o/{o}/problem-reports` | `tarantula problem-reports list` | `reports.problem:list` | D |  |
| `createProblemReport` | POST `/o/{o}/problem-reports` | `tarantula problem-reports create` | `reports.problem:form` | D |  |
| `getProblemReport` | GET `/o/{o}/problem-reports/{reportId}` | `tarantula problem-reports get` | `reports.problem:view` | D |  |
| `downloadProblemReport` | GET `/o/{o}/problem-reports/{reportId}/download` | `tarantula problem-reports download` | — | D | E-TUI-1 |
| `listOrganizationAuditEvents` | GET `/o/{o}/audit-events` | `tarantula audit list` | `settings.activity:list` | R |  |
| `listAuditEvents` | GET `/audit-events` | `tarantula audit installation` | `settings.activity:list` | D |  |
| `getChangelog` | GET `/changelog` | `tarantula changelog` | `about.changelog:view` | D |  |
| `listDeviceModels` | GET `/models` | `tarantula models list` | `settings.general:list` | D |  |
| `getDeviceModel` | GET `/models/{modelSha256}` | `tarantula models get` | `settings.general:view` | D |  |
| `listAssetVersions` | GET `/o/{o}/assets/{assetId}/versions` | `tarantula assets versions list` | `devices.versions:list` | R |  |
| `getAssetVersion` | GET `/o/{o}/assets/{assetId}/versions/{versionId}` | `tarantula assets versions get` | `devices.versions:view` | R |  |
| `getAssetVersionContent` | GET `/o/{o}/assets/{assetId}/versions/{versionId}/content` | `tarantula assets versions content` | `devices.versions:view` | R |  |
| `getAssetConfiguration` | GET `/o/{o}/assets/{assetId}/configuration` | `tarantula assets configuration` | `devices.configuration:view` | R |  |
| `listAssetFacts` | GET `/o/{o}/assets/{assetId}/facts` | `tarantula assets facts` | `devices.facts:list` | R |  |
| `compareTexts` | POST `/o/{o}/diff` | `tarantula diff texts` | `devices.versions:doc` | R |  |
| `getOrganizationTransportPolicy` | GET `/o/{o}/transport-policy` | `tarantula transport-policy get` | `settings.organizations:view` | R |  |
| `putOrganizationTransportPolicy` | PUT `/o/{o}/transport-policy` | `tarantula transport-policy set` | `settings.organizations:form` | R |  |
| `getRetentionPolicy` | GET `/o/{o}/retention-policy` | `tarantula retention policy get` | `settings.retention:view` | R |  |
| `putRetentionPolicy` | PUT `/o/{o}/retention-policy` | `tarantula retention policy set` | `settings.retention:form` | R |  |
| `getRetentionEstimate` | GET `/o/{o}/retention/estimate` | `tarantula retention estimate` | `settings.retention:view` | R |  |
| `whatIfRetention` | POST `/o/{o}/retention/what-if` | `tarantula retention what-if` | `settings.retention:form` | R |  |
| `runRetention` | POST `/o/{o}/retention/runs` | `tarantula retention run` | `settings.retention:confirm` | R |  |
| `protectConfigVersion` | PUT `/o/{o}/assets/{assetId}/versions/{versionId}/protection` | `tarantula assets versions protect` | `devices.versions:confirm` | R |  |
| `unprotectConfigVersion` | DELETE `/o/{o}/assets/{assetId}/versions/{versionId}/protection` | `tarantula assets versions unprotect` | `devices.versions:confirm` | R |  |
| `restoreConfigVersion` | POST `/o/{o}/assets/{assetId}/versions/{versionId}/restore` | `tarantula assets versions restore` | `devices.versions:view` | R |  |
| `getCredentialDeliveryPolicy` | GET `/o/{o}/credential-policy` | `tarantula credential-policy get` | `settings.credential-policy:view` | R |  |
| `putCredentialDeliveryPolicy` | PUT `/o/{o}/credential-policy` | `tarantula credential-policy set` | `settings.credential-policy:form` | R |  |
| `getAssetTransportPolicy` | GET `/o/{o}/assets/{assetId}/transport-policy` | `tarantula assets transport-policy get` | `devices.transport:view` | R |  |
| `patchAssetTransportPolicy` | PATCH `/o/{o}/assets/{assetId}/transport-policy` | `tarantula assets transport-policy set` | `devices.transport:form` | R |  |
| `listCollections` | GET `/o/{o}/collections` | `tarantula collections list` | `devices.collections:list` | R |  |
| `createCollection` | POST `/o/{o}/collections` | `tarantula collections create` | `devices.list:confirm` | R |  |
| `getCollection` | GET `/o/{o}/collections/{collectionId}` | `tarantula collections get` | `devices.collections:view` | R |  |
| `cancelCollection` | POST `/o/{o}/collections/{collectionId}/cancel` | `tarantula collections cancel` | `devices.collections:confirm` | R |  |
| `resolveUncertainJob` | POST `/o/{o}/collections/{collectionId}/jobs/{jobId}/resolution` | `tarantula collections resolve` | `devices.collections:confirm` | R |  |
| `listGitDestinations` | GET `/o/{o}/git-destinations` | `tarantula git-destinations list` | `settings.git-export:list` | R |  |
| `createGitDestination` | POST `/o/{o}/git-destinations` | `tarantula git-destinations create` | `settings.git-export:form` | R |  |
| `getGitDestination` | GET `/o/{o}/git-destinations/{destinationId}` | `tarantula git-destinations get` | `settings.git-export:view` | R |  |
| `updateGitDestination` | PATCH `/o/{o}/git-destinations/{destinationId}` | `tarantula git-destinations update` | `settings.git-export:form` | R |  |
| `deleteGitDestination` | DELETE `/o/{o}/git-destinations/{destinationId}` | `tarantula git-destinations delete` | `settings.git-export:confirm` | R |  |
| `testGitDestination` | POST `/o/{o}/git-destinations/{destinationId}/test` | `tarantula git-destinations test` | `settings.git-export:confirm` | R |  |
| `runGitDestination` | POST `/o/{o}/git-destinations/{destinationId}/run` | `tarantula git-destinations run` | `settings.git-export:confirm` | R |  |
| `acknowledgeGitDestinationDivergence` | POST `/o/{o}/git-destinations/{destinationId}/acknowledge-divergence` | `tarantula git-destinations acknowledge-divergence` | `settings.git-export:confirm` | R |  |
| `listGitDestinationExports` | GET `/o/{o}/git-destinations/{destinationId}/exports` | `tarantula git-destinations exports` | `settings.git-export:list` | R |  |
| `listSchedules` | GET `/o/{o}/schedules` | `tarantula schedules list` | `schedules.list:list` | R |  |
| `createSchedule` | POST `/o/{o}/schedules` | `tarantula schedules create` | `schedules.list:doc` | R |  |
| `getSchedule` | GET `/o/{o}/schedules/{scheduleId}` | `tarantula schedules get` | `schedules.detail:view` | R |  |
| `replaceSchedule` | PUT `/o/{o}/schedules/{scheduleId}` | `tarantula schedules replace` | `schedules.detail:doc` | R |  |
| `removeSchedule` | DELETE `/o/{o}/schedules/{scheduleId}` | `tarantula schedules remove` | `schedules.detail:confirm` | R |  |
| `pauseSchedule` | POST `/o/{o}/schedules/{scheduleId}/pause` | `tarantula schedules pause` | `schedules.detail:confirm` | R |  |
| `resumeSchedule` | POST `/o/{o}/schedules/{scheduleId}/resume` | `tarantula schedules resume` | `schedules.detail:confirm` | R |  |
| `runSchedule` | POST `/o/{o}/schedules/{scheduleId}/run` | `tarantula schedules run` | `schedules.detail:confirm` | R |  |
| `listScheduleExecutions` | GET `/o/{o}/schedules/{scheduleId}/executions` | `tarantula schedules executions list` | `schedules.detail:list` | R |  |
| `cancelScheduleExecution` | POST `/o/{o}/schedules/{scheduleId}/executions/{executionId}/cancel` | `tarantula schedules executions cancel` | `schedules.detail:confirm` | R |  |
| `listServerRuns` | GET `/o/{o}/server-runs` | `tarantula server-runs list` | `schedules.runs:list` | R |  |
| `listChangeWindows` | GET `/o/{o}/change-windows` | `tarantula change-windows list` | `schedules.windows:list` | R |  |
| `createChangeWindow` | POST `/o/{o}/change-windows` | `tarantula change-windows create` | `schedules.windows:form` | R |  |
| `evaluateChangeWindows` | GET `/o/{o}/change-windows/evaluate` | `tarantula change-windows evaluate` | `schedules.windows:view` | R |  |
| `getChangeWindow` | GET `/o/{o}/change-windows/{windowId}` | `tarantula change-windows get` | `schedules.windows:view` | R |  |
| `replaceChangeWindow` | PUT `/o/{o}/change-windows/{windowId}` | `tarantula change-windows replace` | `schedules.windows:form` | R |  |
| `removeChangeWindow` | DELETE `/o/{o}/change-windows/{windowId}` | `tarantula change-windows remove` | `schedules.windows:confirm` | R |  |
| `getSchedulePolicy` | GET `/o/{o}/schedule-policy` | `tarantula schedule-policy get` | `schedules.list:view` | R |  |
| `updateSchedulePolicy` | PUT `/o/{o}/schedule-policy` | `tarantula schedule-policy set` | `schedules.list:form` | R |  |
| `listPolicies` | GET `/o/{o}/policies` | `tarantula policies list` | `compliance.policies:list` | R |  |
| `createPolicy` | POST `/o/{o}/policies` | `tarantula policies create` | `compliance.policies:doc` | R |  |
| `getPolicy` | GET `/o/{o}/policies/{policyId}` | `tarantula policies get` | `compliance.policy:view` | R |  |
| `listPolicyRevisions` | GET `/o/{o}/policies/{policyId}/revisions` | `tarantula policies revisions list` | `compliance.policy:list` | R |  |
| `comparePolicyRevisions` | GET `/o/{o}/policies/{policyId}/revisions/diff` | `tarantula policies revisions diff` | `compliance.policy:view` | R |  |
| `getPolicyRevision` | GET `/o/{o}/policies/{policyId}/revisions/{revision}` | `tarantula policies revisions get` | `compliance.policy:view` | R |  |
| `updatePolicyDraft` | PUT `/o/{o}/policies/{policyId}/draft` | `tarantula policies draft put` | `compliance.policy:doc` | R |  |
| `restorePolicyDraft` | POST `/o/{o}/policies/{policyId}/draft` | `tarantula policies draft restore` | `compliance.policy:confirm` | R |  |
| `discardPolicyDraft` | DELETE `/o/{o}/policies/{policyId}/draft` | `tarantula policies draft discard` | `compliance.policy:confirm` | R |  |
| `publishPolicy` | POST `/o/{o}/policies/{policyId}/publish` | `tarantula policies publish` | `compliance.policy:confirm` | R |  |
| `retirePolicy` | POST `/o/{o}/policies/{policyId}/retire` | `tarantula policies retire` | `compliance.policy:confirm` | R |  |
| `duplicatePolicy` | POST `/o/{o}/policies/{policyId}/duplicate` | `tarantula policies duplicate` | `compliance.policy:form` | R |  |
| `simulatePolicy` | POST `/o/{o}/policies/{policyId}/simulate` | `tarantula policies simulate` | `compliance.policy:confirm` | R |  |
| `getPolicySimulation` | GET `/o/{o}/policies/{policyId}/simulations/{simulationId}` | `tarantula policies simulations get` | `compliance.policy:view` | R |  |
| `listPolicySimulationAffected` | GET `/o/{o}/policies/{policyId}/simulations/{simulationId}/affected` | `tarantula policies simulations affected` | `compliance.policy:list` | R |  |
| `cancelPolicySimulation` | POST `/o/{o}/policies/{policyId}/simulations/{simulationId}/cancel` | `tarantula policies simulations cancel` | `compliance.policy:confirm` | R |  |
| `importPolicyReference` | POST `/o/{o}/policies/{policyId}/import-reference` | `tarantula policies import-reference` | `compliance.policy:doc` | R |  |
| `generatePolicyFromDiff` | POST `/o/{o}/policies/{policyId}/from-diff` | `tarantula policies from-diff` | `compliance.policy:doc` | R |  |
| `listPolicyExceptions` | GET `/o/{o}/policies/{policyId}/exceptions` | `tarantula policies exceptions list` | `compliance.policy:list` | R |  |
| `createPolicyException` | POST `/o/{o}/policies/{policyId}/exceptions` | `tarantula policies exceptions create` | `compliance.policy:form` | R |  |
| `revokePolicyException` | DELETE `/o/{o}/policies/{policyId}/exceptions/{exceptionId}` | `tarantula policies exceptions revoke` | `compliance.policy:confirm` | R |  |
| `listAssetCompliance` | GET `/o/{o}/assets/{assetId}/compliance` | `tarantula assets compliance` | `devices.compliance:list` | R |  |
| `listPolicyResults` | GET `/o/{o}/policies/{policyId}/results` | `tarantula policies results` | `compliance.policy:list` | R |  |
| `getComplianceSummary` | GET `/o/{o}/compliance/summary` | `tarantula compliance summary` | `compliance.overview:view` | R |  |
| `listComplianceChanges` | GET `/o/{o}/compliance/changes` | `tarantula compliance changes` | `compliance.overview:list` | R |  |
| `listAlerts` | GET `/o/{o}/alerts` | `tarantula alerts list` | `alerts.list:list` | R |  |
| `getAlert` | GET `/o/{o}/alerts/{alertId}` | `tarantula alerts get` | `alerts.detail:view` | R |  |
| `acknowledgeAlert` | POST `/o/{o}/alerts/{alertId}/acknowledge` | `tarantula alerts acknowledge` | `alerts.detail:confirm` | R |  |
| `silenceAlert` | POST `/o/{o}/alerts/{alertId}/silence` | `tarantula alerts silence` | `alerts.detail:form` | R |  |
| `resolveAlert` | POST `/o/{o}/alerts/{alertId}/resolve` | `tarantula alerts resolve` | `alerts.detail:confirm` | R |  |
| `getAlertSettings` | GET `/o/{o}/alert-settings` | `tarantula alert-settings get` | `alerts.settings:view` | R |  |
| `putAlertSettings` | PUT `/o/{o}/alert-settings` | `tarantula alert-settings set` | `alerts.settings:form` | R |  |
| `listNotificationChannels` | GET `/o/{o}/notification-channels` | `tarantula notification-channels list` | `settings.notifications:list` | R |  |
| `createNotificationChannel` | POST `/o/{o}/notification-channels` | `tarantula notification-channels create` | `settings.notifications:doc` | R |  |
| `getNotificationChannel` | GET `/o/{o}/notification-channels/{channelId}` | `tarantula notification-channels get` | `settings.notifications:view` | R |  |
| `replaceNotificationChannel` | PUT `/o/{o}/notification-channels/{channelId}` | `tarantula notification-channels replace` | `settings.notifications:doc` | R |  |
| `deleteNotificationChannel` | DELETE `/o/{o}/notification-channels/{channelId}` | `tarantula notification-channels delete` | `settings.notifications:confirm` | R |  |
| `testNotificationChannel` | POST `/o/{o}/notification-channels/{channelId}/test` | `tarantula notification-channels test` | `settings.notifications:confirm` | R |  |
| `listNotificationRules` | GET `/o/{o}/notification-rules` | `tarantula notification-rules list` | `settings.notifications:list` | R |  |
| `createNotificationRule` | POST `/o/{o}/notification-rules` | `tarantula notification-rules create` | `settings.notifications:form` | R |  |
| `replaceNotificationRule` | PUT `/o/{o}/notification-rules/{ruleId}` | `tarantula notification-rules replace` | `settings.notifications:form` | R |  |
| `deleteNotificationRule` | DELETE `/o/{o}/notification-rules/{ruleId}` | `tarantula notification-rules delete` | `settings.notifications:confirm` | R |  |
| `listNotificationDeliveries` | GET `/o/{o}/notification-deliveries` | `tarantula notification-deliveries list` | `settings.notifications:list` | R |  |
| `retryNotificationDelivery` | POST `/o/{o}/notification-deliveries/{deliveryId}/retry` | `tarantula notification-deliveries retry` | `settings.notifications:confirm` | R |  |
| `listNotifications` | GET `/o/{o}/notifications` | `tarantula notifications list` | `bell:list` | D |  |
| `getUnreadNotificationCount` | GET `/o/{o}/notifications/unread-count` | `tarantula notifications unread-count` | `bell:view` | D |  |
| `readAllNotifications` | POST `/o/{o}/notifications/read-all` | `tarantula notifications read-all` | `bell:confirm` | D |  |
| `readNotification` | POST `/o/{o}/notifications/{notificationId}/read` | `tarantula notifications read` | `bell:confirm` | D |  |
| `listNotificationDestinations` | GET `/notification-destinations` | `tarantula notification-destinations list` | `settings.notification-destinations:list` | D |  |
| `createNotificationDestination` | POST `/notification-destinations` | `tarantula notification-destinations create` | `settings.notification-destinations:form` | D |  |
| `replaceNotificationDestination` | PUT `/notification-destinations/{destinationId}` | `tarantula notification-destinations replace` | `settings.notification-destinations:form` | D |  |
| `deleteNotificationDestination` | DELETE `/notification-destinations/{destinationId}` | `tarantula notification-destinations delete` | `settings.notification-destinations:confirm` | D |  |
| `previewChange` | POST `/o/{o}/changes/preview` | `tarantula changes preview` | `compliance.changes:view` | R |  |
| `listChanges` | GET `/o/{o}/changes` | `tarantula changes list` | `compliance.changes:list` | R |  |
| `createChange` | POST `/o/{o}/changes` | `tarantula changes create` | `compliance.changes:form` | R |  |
| `getChange` | GET `/o/{o}/changes/{changeId}` | `tarantula changes get` | `compliance.changes:view` | R |  |
| `previewExistingChange` | POST `/o/{o}/changes/{changeId}/preview` | `tarantula changes preview-existing` | `compliance.changes:view` | R |  |
| `confirmChange` | POST `/o/{o}/changes/{changeId}/confirm` | `tarantula changes confirm` | `compliance.changes:secret` | D |  |
| `cancelChange` | POST `/o/{o}/changes/{changeId}/cancel` | `tarantula changes cancel` | `compliance.changes:confirm` | R |  |
| `resolveChange` | POST `/o/{o}/changes/{changeId}/resolve` | `tarantula changes resolve` | `compliance.changes:secret` | D |  |
| `listChangeCycleBlocks` | GET `/o/{o}/change-cycle-blocks` | `tarantula change-cycle-blocks list` | `compliance.changes:list` | R |  |
| `releaseChangeCycleBlock` | POST `/o/{o}/change-cycle-blocks/{blockId}/release` | `tarantula change-cycle-blocks release` | `compliance.changes:confirm` | R |  |
| `getChangeSettings` | GET `/o/{o}/change-settings` | `tarantula change-settings get` | `compliance.settings:view` | R |  |
| `putChangeSettings` | PUT `/o/{o}/change-settings` | `tarantula change-settings set` | `compliance.settings:secret` | D |  |
| `getWritePolicy` | GET `/o/{o}/write-policy` | `tarantula write-policy get` | `compliance.settings:view` | R |  |
| `putWritePolicy` | PUT `/o/{o}/write-policy` | `tarantula write-policy set` | `compliance.settings:secret` | D |  |
| `listWriteAuthorizations` | GET `/o/{o}/write-authorizations` | `tarantula write-authorizations list` | `compliance.settings:list` | R |  |
| `getWriteAuthorization` | GET `/o/{o}/write-authorizations/{authorizationId}` | `tarantula write-authorizations get` | `compliance.settings:view` | R |  |
| `revokeWriteAuthorization` | POST `/o/{o}/write-authorizations/{authorizationId}/revoke` | `tarantula write-authorizations revoke` | `compliance.settings:confirm` | R |  |
| `listServiceAccounts` | GET `/o/{o}/service-accounts` | `tarantula service-accounts list` | `settings.service-accounts:list` | D |  |
| `createServiceAccount` | POST `/o/{o}/service-accounts` | `tarantula service-accounts create` | `settings.service-accounts:form` | D |  |
| `getServiceAccount` | GET `/o/{o}/service-accounts/{serviceAccountId}` | `tarantula service-accounts get` | `settings.service-accounts:view` | D |  |
| `updateServiceAccount` | PATCH `/o/{o}/service-accounts/{serviceAccountId}` | `tarantula service-accounts update` | `settings.service-accounts:form` | D |  |
| `revokeServiceAccount` | DELETE `/o/{o}/service-accounts/{serviceAccountId}` | `tarantula service-accounts revoke` | `settings.service-accounts:confirm` | D |  |
| `adoptServiceAccount` | POST `/o/{o}/service-accounts/{serviceAccountId}/adopt` | `tarantula service-accounts adopt` | `settings.service-accounts:secret` | D |  |
| `listServiceAccountTokens` | GET `/o/{o}/service-accounts/{serviceAccountId}/tokens` | `tarantula service-accounts tokens list` | `settings.service-accounts:list` | D |  |
| `issueServiceAccountToken` | POST `/o/{o}/service-accounts/{serviceAccountId}/tokens` | `tarantula service-accounts tokens issue` | `settings.service-accounts:secret` | D |  |
| `revokeServiceAccountToken` | DELETE `/o/{o}/service-accounts/{serviceAccountId}/tokens/{tokenId}` | `tarantula service-accounts tokens revoke` | `settings.service-accounts:confirm` | D |  |
| `getOwnServiceToken` | GET `/auth/service-token` | `tarantula whoami` | `settings.security:view` | T |  |
| `listDiscoveryScopes` | GET `/o/{o}/discovery-scopes` | `tarantula discovery scopes list` | `tools.scopes:list` | R |  |
| `createDiscoveryScope` | POST `/o/{o}/discovery-scopes` | `tarantula discovery scopes create` | `tools.scopes:form` | D |  |
| `getDiscoveryScope` | GET `/o/{o}/discovery-scopes/{scopeId}` | `tarantula discovery scopes get` | `tools.scopes:view` | R |  |
| `updateDiscoveryScope` | PUT `/o/{o}/discovery-scopes/{scopeId}` | `tarantula discovery scopes replace` | `tools.scopes:form` | D |  |
| `removeDiscoveryScope` | DELETE `/o/{o}/discovery-scopes/{scopeId}` | `tarantula discovery scopes remove` | `tools.scopes:confirm` | D |  |
| `listPortChecks` | GET `/o/{o}/port-checks` | `tarantula port-checks list` | `tools.port-checks:list` | R |  |
| `createPortCheck` | POST `/o/{o}/port-checks` | `tarantula port-checks create` | `tools.port-checks:form` | D |  |
| `getPortCheck` | GET `/o/{o}/port-checks/{checkId}` | `tarantula port-checks get` | `tools.port-checks:view` | R |  |
| `cancelPortCheck` | POST `/o/{o}/port-checks/{checkId}/cancel` | `tarantula port-checks cancel` | `tools.port-checks:confirm` | D |  |
| `listDiscoveryRuns` | GET `/o/{o}/discovery-runs` | `tarantula discovery runs list` | `tools.runs:list` | R |  |
| `createDiscoveryRun` | POST `/o/{o}/discovery-runs` | `tarantula discovery runs create` | `tools.runs:form` | D |  |
| `getDiscoveryRun` | GET `/o/{o}/discovery-runs/{runId}` | `tarantula discovery runs get` | `tools.runs:view` | R |  |
| `cancelDiscoveryRun` | POST `/o/{o}/discovery-runs/{runId}/cancel` | `tarantula discovery runs cancel` | `tools.runs:confirm` | D |  |
| `listDiscoveryRunCandidates` | GET `/o/{o}/discovery-runs/{runId}/candidates` | `tarantula discovery runs candidates` | `tools.runs:list` | R |  |
| `listDiscoveryCandidates` | GET `/o/{o}/discovery-candidates` | `tarantula discovery candidates list` | `tools.candidates:list` | R |  |
| `getDiscoveryCandidate` | GET `/o/{o}/discovery-candidates/{candidateId}` | `tarantula discovery candidates get` | `tools.candidates:view` | R |  |
| `ignoreDiscoveryCandidate` | POST `/o/{o}/discovery-candidates/{candidateId}/ignore` | `tarantula discovery candidates ignore` | `tools.candidates:confirm` | D |  |
| `restoreDiscoveryCandidate` | POST `/o/{o}/discovery-candidates/{candidateId}/restore` | `tarantula discovery candidates restore` | `tools.candidates:confirm` | D |  |
| `registerDiscoveryCandidate` | POST `/o/{o}/discovery-candidates/{candidateId}/register` | `tarantula discovery candidates register` | `tools.candidates:form` | D |  |
| `getTopologyGraph` | GET `/o/{o}/topology/graph` | `tarantula topology graph` | `topology.graph:view` | R |  |
| `listTopologyLinks` | GET `/o/{o}/topology/links` | `tarantula topology links list` | `topology.links:list` | R |  |
| `createTopologyLink` | POST `/o/{o}/topology/links` | `tarantula topology links create` | `topology.links:form` | R |  |
| `getTopologyLink` | GET `/o/{o}/topology/links/{linkId}` | `tarantula topology links get` | `topology.links:view` | R |  |
| `updateTopologyLink` | PATCH `/o/{o}/topology/links/{linkId}` | `tarantula topology links update` | `topology.links:form` | R |  |
| `deleteTopologyLink` | DELETE `/o/{o}/topology/links/{linkId}` | `tarantula topology links delete` | `topology.links:confirm` | R |  |
| `resolveTopologyLink` | POST `/o/{o}/topology/links/{linkId}/resolve` | `tarantula topology links resolve` | `topology.links:form` | R |  |
| `listTopologyNodes` | GET `/o/{o}/topology/nodes` | `tarantula topology nodes list` | `topology.nodes:list` | R |  |
| `bindTopologyNode` | POST `/o/{o}/topology/nodes/{nodeId}/bind` | `tarantula topology nodes bind` | `topology.nodes:form` | R |  |
| `unbindTopologyNode` | POST `/o/{o}/topology/nodes/{nodeId}/unbind` | `tarantula topology nodes unbind` | `topology.nodes:confirm` | R |  |
| `refreshTopology` | POST `/o/{o}/topology/refresh` | `tarantula topology refresh` | `topology.graph:confirm` | R |  |
| `getTopologySettings` | GET `/o/{o}/topology-settings` | `tarantula topology settings get` | `topology.settings:view` | R |  |
| `putTopologySettings` | PUT `/o/{o}/topology-settings` | `tarantula topology settings set` | `topology.settings:form` | R |  |
| `getAssetNeighbors` | GET `/o/{o}/assets/{assetId}/neighbors` | `tarantula assets neighbors` | `devices.neighbors:list` | R |  |
| `createTerminalSession` | POST `/o/{o}/assets/{assetId}/terminal-sessions` | `tarantula terminal sessions create` | — | D | E-TUI-2 |
| `getTerminalAvailability` | GET `/o/{o}/assets/{assetId}/terminal-availability` | `tarantula terminal availability` | `devices.terminal:view` | D |  |
| `getTerminalCredentials` | GET `/o/{o}/assets/{assetId}/terminal-credentials` | `tarantula terminal credentials get` | `devices.terminal:view` | D |  |
| `putTerminalCredentials` | PUT `/o/{o}/assets/{assetId}/terminal-credentials` | `tarantula terminal credentials set` | `devices.terminal:secret` | D |  |
| `listTerminalSessions` | GET `/o/{o}/terminal-sessions` | `tarantula terminal sessions list` | `tools.terminal-sessions:list` | D |  |
| `getTerminalSession` | GET `/o/{o}/terminal-sessions/{sessionId}` | `tarantula terminal sessions get` | `tools.terminal-sessions:view` | D |  |
| `closeTerminalSession` | POST `/o/{o}/terminal-sessions/{sessionId}/close` | `tarantula terminal sessions close` | `tools.terminal-sessions:confirm` | D |  |
| `downloadTerminalRecording` | GET `/o/{o}/terminal-sessions/{sessionId}/recording` | `tarantula terminal sessions recording` | — | D | E-TUI-1 |
| `getTerminalSettings` | GET `/o/{o}/terminal-settings` | `tarantula terminal settings get` | `settings.terminal:view` | D |  |
| `putTerminalSettings` | PUT `/o/{o}/terminal-settings` | `tarantula terminal settings set` | `settings.terminal:secret` | D |  |
| `connectTerminalWebSocket` | GET `/terminal/ws` | — | — | D | E-CLI-1, E-TUI-2 |
| `getAutomationSettings` | GET `/o/{o}/automation-settings` | `tarantula automation-settings get` | `compliance.settings:view` | D |  |
| `putAutomationSettings` | PUT `/o/{o}/automation-settings` | `tarantula automation-settings set` | `compliance.settings:secret` | D |  |
| `listAutomationAuthorizations` | GET `/o/{o}/automation-authorizations` | `tarantula automation-authorizations list` | `compliance.settings:list` | D |  |
| `createAutomationAuthorization` | POST `/o/{o}/automation-authorizations` | `tarantula automation-authorizations create` | `compliance.settings:form` | D |  |
| `getAutomationAuthorization` | GET `/o/{o}/automation-authorizations/{authorizationId}` | `tarantula automation-authorizations get` | `compliance.settings:view` | D |  |
| `renewAutomationAuthorization` | PUT `/o/{o}/automation-authorizations/{authorizationId}` | `tarantula automation-authorizations renew` | `compliance.settings:form` | D |  |
| `revokeAutomationAuthorization` | DELETE `/o/{o}/automation-authorizations/{authorizationId}` | `tarantula automation-authorizations revoke` | `compliance.settings:confirm` | D |  |

Gerado por `tools/check_parity.py --tabela`: **291** operações, **290** com comando da CLI, **285** com tela da TUI, **7** isenções, **0** pendentes.
<!-- parity:end -->

Contagem (do mesmo script, 11/11/2026): **214** operações atuais com comando CLI (**214/214**); **211** com tela TUI e **3** isenções (`E-TUI-1`); 168 `R`, 46 `D`. Com a T2: **224** operações, **10** novas com comando e tela. O Gerente confere o total contra o lint do OpenAPI e a saída de `check_parity.py`, nunca contra este número.

### Operações com segredo ou TOTP (como a CLI as alimenta)

| Operação (comando) | Segredo | Entrada |
|---|---|---|
| `login` | senha, TOTP | prompt mascarado (TTY) |
| `account password change` | senha atual, nova, TOTP | prompt mascarado; **nunca** `argv` |
| `account totp rotate` | senha atual, TOTP atual, segredo novo, TOTP novo | prompt; segredo novo gerado no cliente e mostrado uma vez |
| `users create` | senha, segredo TOTP, código | prompt; segredo gerado no cliente |
| `credentials create`, `credentials set-secret` | segredo do perfil (senha, chave privada, token, comunidade SNMP…) | `--secret-stdin` (JSON de uma linha), `--secret-file` ou prompt campo a campo mascarado; **nunca** em `argv` |
| `agents enrollment-grants issue` | **devolve** segredo | uma vez, como acima |
| `changes confirm`/`resolve`, `change-settings set`, `write-policy set`, `service-accounts tokens issue`/`adopt` | TOTP | prompt mascarado; exige TTY |

### Provas exigidas

- **Código de saída por tipo de erro:** um teste por linha da tabela contra o SERVER real (banco descartável, `TARANTULA_TEST_REQUIRE_DB=1`, `tarantula_cli_*`): `401` ⇒ 4, `403` ⇒ 5, `404` ⇒ 6, `409` com chave diferente ⇒ 7, `412` ⇒ 7, `429` ⇒ 8, SERVER parado ⇒ 9, corpo mutilado ⇒ 10, sem TTY e sem `--yes` ⇒ 11, `--wait` com final `failed` ⇒ 12, `--all` com teto ⇒ 13; `--version`/uso inválido ⇒ 2.
- **Sem segredo em `argv`:** teste estático da árvore + varredura de `ps` com **controle positivo** (acima).
- **Sem TTY usa token:** com `--token-file` roda; sem credencial e sem TTY ⇒ 4 sem perguntar; com stdin fechado nunca bloqueia (tempo esgotado do teste = falha).
- **Armazenamento:** Linux (WSL/contêiner): arquivo nasce `0600`/diretório `0700`; mudar o modo para `0644` ⇒ leitura recusada (**controle positivo:** o mesmo arquivo com `0600` é lido); Windows: o *blob* não contém o token em claro (varredura com token plantado acha o texto no arquivo **de texto de teste** e **não** o acha no `credentials.dat`); credencial emitida para a origem A não é enviada à origem B.
- **Saída JSON:** toda saída de teste valida contra `crates/cli/schema/*.json`; stdout vazio em erro; `ndjson` com uma linha por item; `--all` com três páginas.
- **Sanitização do terminal:** um ativo cujo nome tem `\x1b]52;c;…\x07` e `\x1b[2J` aparece **inerte** em `human` e escapado em `json` (controle positivo: o mesmo texto cru *seria* interpretado pelo emulador de teste).
- **Idempotência/`If-Match` pela CLI:** repetir um comando com `--idempotency-key` ⇒ um efeito; `assets update` com `--if-match` antigo ⇒ código 7 e nada alterado.
- **Mutações provadas (até 8):** (M1) aceitar `--password VALOR`; (M2) ler token de variável de ambiente; (M3) criar arquivo de credencial com modo largo; (M4) enviar credencial à origem errada; (M5) `--yes` dispensar `changes confirm`; (M6) imprimir o token emitido na segunda chamada (replay); (M7) deixar o ESC passar ao terminal; (M8) mapear `409` para código 0. Quebrar, rodar `cli`, restaurar, conferir por hash.

### Dívidas e riscos

- ~224 comandos: muito código repetitivo; mitigado pela `ops` por operação e pelo manifesto; **não** gerar código a partir da OpenAPI (decisão do roadmap).
- Sessão humana de 15 min de inatividade torna o uso interativo esporádico mais chato que a WEB; a mitigação é o token de serviço para automação; renovação aguarda decisão (índice).
- DPAPI protege contra outro usuário e contra cópia do arquivo para outra máquina, **não** contra código rodando como o mesmo usuário (limite do próprio DPAPI); idem para o arquivo `0600`. Declarado.
- `systemd-creds` (se escolhido) depende da versão do `systemd` (opção `--user`); a T4 detecta e falha fechada, sem prometer compatibilidade.

## Implementação (06-T4): o que entrou, provado, não provado, dívidas

Estado: **crate `tarantula-cli` (binário `tarantula`) implementada e testada em Windows (E1: banco descartável em loopback, SERVER real); revisão do Sênior (armazenamento da credencial, segredo em `argv`) ainda não feita.** Sem migração e sem alteração do SERVER além de `Cargo.toml` da raiz (membro), `Cargo.lock` (clap e 3 transitivas) e `tools/verificar.py` (`CRATES` e a asserção de `dependents` do selftest). Fontes dos números: os comandos citados, em 11/11/2026.

### O que entrou (`Tarantula-SERVER/crates/cli/`)

| Arquivo | Conteúdo |
|---|---|
| `src/table.rs` | `COMMANDS`: **uma linha por operação** da OpenAPI (257 em 11/11/2026): palavras do comando, `operationId`, método, `2xx` declarado, ids de caminho, parâmetros de consulta tipados, `If-Match`, `Idempotency-Key`, forma do corpo/da resposta, bandeiras `CONFIRM`/`TTY`/`TOTP`/`SPECIAL`, `R`/`D`/`T`. O primeiro texto saiu de um script descartável (como no T3); desde então é mantido à mão e **conferido por teste** contra a OpenAPI |
| `src/dispatch.rs`, `src/queries.rs` | a camada `ops` do contrato: **um ponteiro de função por operação** (250; as 7 de login/sessão/senha/TOTP são de `local.rs`) que chama o método do `api-client` com os argumentos já montados; `queries.rs` monta as 43 estruturas de consulta tipadas dos `--flags` |
| `src/tree.rs` | a árvore do `clap` (builder, sem `derive`) montada **da tabela** mais os comandos locais; globais e flags por folha |
| `src/app.rs` | `run`: perfil, credencial, organização (ID ou nome), corpo (`--data-file`/`--set`), confirmação, `--all`/`--max-items`, `--wait`, download, entrega única de segredo emitido, saída e código de saída |
| `src/local.rs` | `login`/`logout`/`whoami`, `account password change`, `account totp rotate`, `users create` (segredo TOTP gerado no cliente), `profile *`, `token store/forget`, `doctor`, `status`, `version`, `sync` |
| `src/store.rs` | perfis e armazenamento protegido: **DPAPI** (Windows), **arquivo 0600 em diretório 0700** com `O_EXCL`/`O_NOFOLLOW` e leitura recusada com modo largo ou dono diferente (Unix), `systemd-creds` opcional sem queda silenciosa (Unix) |
| `src/render.rs`, `src/error.rs`, `src/args.rs`, `src/io.rs` | envelopes `tarantula.cli.*/v1`, tabela e árvore em texto, sanitização, códigos de saída 0–13, `Args`/`Out`, `Io` (a fronteira com o terminal: TTY, prompts e entrada padrão, trocável nos testes) |
| `schema/*.json` | os 7 esquemas (`result`, `list`, `accepted`, `empty`, `error`, `whoami`, `doctor`) no subconjunto `type`/`required`/`properties`/`enum`/`const`/`items`/`additionalProperties` |
| `parity.json` | o manifesto `operationId -> {cli, tui}` que a [T7](06-T7-paridade.md) consome (`exemptions` com `E-TUI-1`; `pending` vazio). A coluna `tui` vem do inventário acima; as **33** operações que o inventário não tinha (descoberta, verificador de portas, topologia) **ficam sem `tui`**: a T5 as completa |
| `tests/` | `offline.rs` (SERVER falso), `binary.rs` (o executável como processo), `coverage.rs`, `schemas.rs`, `download.rs`, `live.rs` (SERVER real), `support_io/` (terminal de mentira) |

### Relatório P-01 da dependência `clap` (DEC-131; pendente de merge pelo responsável)

| Item | Valor |
|---|---|
| Crate, versão | `clap =4.6.7` (versão fixa com `=`) |
| Licença | MIT OR Apache-2.0 (`Cargo.toml` da crate no registro local) |
| Mantenedor | organização `clap-rs` (https://github.com/clap-rs/clap) |
| Tamanho do código-fonte | 562 KiB `clap` + 1 116 KiB `clap_builder` + 70 KiB `clap_lex` + 107 KiB `anstyle` (`du -sk` do registro local, 11/11/2026) |
| Árvore transitiva **nova** no `Cargo.lock` | `clap_builder 4.6.7`, `clap_lex 1.1.1`, `anstyle 1.0.14` (**3** além do `clap`; `git diff Cargo.lock`: só essas 4 mais o membro `tarantula-cli`; `cargo tree -p clap@4.6.7 -e normal,features`) |
| Features | `default-features = false`, `std`, `help`, `usage`, `error-context`, `string` (ids e nomes montados em tempo de execução). **Sem** `derive` (o `clap_derive`, `syn` e `proc-macro2` novos ficam fora: a árvore sai da tabela), sem `color`/`anstream`, sem `suggestions` (`strsim`), sem `env` (nenhuma variável de ambiente carrega segredo) |
| `cargo audit` | **não rodou** (`cargo-audit` não está instalado) |
| `cargo deny` (0.20.2, `--offline`, banco de avisos de 23/10/2026) | `check advisories` falha por **7 avisos RUSTSEC em dependências que já existiam** (`RUSTSEC-2026-0346/0347/0348/0349/0381/0382/0385`: pilha TLS e raízes, usadas também pelo `api-client`); **nenhuma menção a `clap`, `clap_builder`, `clap_lex` ou `anstyle`** (`grep` = 0). `check licenses` não é conclusivo: **não há `deny.toml`** no repositório (sem lista de licenças permitidas) |
| Justificativa | a CLI tem **257 comandos de operação** (contagem de `COMMANDS` em 11/11/2026, conferida contra a OpenAPI pelo teste) mais os locais; um analisador manual repetiria ajuda, validação de uso, conflitos (`--all` × `--cursor`) e erros 257 vezes, com custo alto de paridade (Pergunta 3); com o builder dinâmico o `clap` custa 3 transitivas e nenhuma macro. Alternativa não escolhida: analisador manual como em `collections_cli.rs` (a ajuda por comando e a validação sairiam à mão) |

### Decisões de implementação (o Gerente confirma ou corrige)

1. **Tabela de dados, não `derive`.** O `clap` é usado pelo builder, a partir de `COMMANDS` (uma fonte). O teste `coverage.rs` liga **OpenAPI ↔ tabela ↔ despacho ↔ manifesto ↔ árvore**: operação sem comando, comando fantasma, folha sem manifesto, método/`2xx`/ids de caminho divergentes e *folha que também é ramo* falham.
2. **`ops` = `dispatch.rs` + o pipeline de `app::run_api`.** A TUI (T5) reaproveita `dispatch::call(&client, "listSites", &args)`, `Args` e `Out`; não existem funções nomeadas `ops::sites::list`. O despacho é uma **tabela de ponteiros de função** (cada operação com corpo próprio) porque um `match` único somava os 250 futuros no quadro da função e **estourava a pilha em modo debug** (visto nos testes, Windows). Cada chamada vai para o *heap* (`Box::pin`).
3. **Nomes de comando que divergem da tabela do contrato**, para a árvore do `clap` ter folha **ou** ramo (nunca os dois): `changes preview-existing` (era `changes preview ID`), `users sessions revoke-all` (era `… revoke --all`), `audit installation` (era `audit list --installation`), `schedules executions list` (era `schedules executions`). `whoami` une `getCurrentIdentity` e `getOwnServiceToken` (escolhe pelo tipo da credencial: `tsa_` ou sessão). As **33** operações sem nome no inventário ganharam: `discovery scopes|runs|candidates …`, `port-checks list|create|get|cancel`, `topology graph|links …|nodes …|refresh|settings get|set`, `assets neighbors`. `sync` é atalho de `collections create`. **`tarantula tui` não está registrado** (é da T5; a árvore aceita folha local nova sem mexer na tabela).
4. **Corpo: `--data-file ARQ|-` e `--set CHAVE=VALOR`** (valor JSON se for JSON, senão texto), sem formulário. `--set` **recusa** chave com `password`, `secret`, `token`, `totp`, `private`, `community` ou `passphrase` (iria para `argv`): código 2 e nada enviado. O erro de desserialização do corpo apaga o texto entre aspas (o `serde` cita o valor recebido).
5. **`--if-match` é obrigatório nas operações com revisão** (a CLI **não** lê a revisão sozinha antes de escrever: manter a concorrência otimista explícita). O contrato dizia "lê a revisão atual e a mostra": ficou como `sites get` mostrando o `ETag`.
6. **A saída `data` é o modelo tipado do `api-client` re-serializado**, não os bytes do SERVER: campos que o cliente não conhece são descartados, as chaves saem em ordem alfabética e o `status` do envelope é o **`2xx` que a OpenAPI declara** (o cliente não expõe o status real, p. ex. `201` × `200`). Desvio do "corpo do SERVER sem renomear" do contrato; o conteúdo, os nomes e os valores são os do SERVER.
7. **Variáveis de ambiente lidas**: `TARANTULA_PROFILE`, `TARANTULA_SERVER`, `TARANTULA_TOKEN_FILE` (um caminho) e `TARANTULA_CONFIG_DIR` (**nova**, um caminho: testes e instalações; nenhuma carrega segredo). Prova: o binário ignora `TARANTULA_TOKEN`, `TARANTULA_API_TOKEN`, `TARANTULA_PASSWORD`, `TARANTULA_TOTP` e `TARANTULA_SESSION` plantados.
8. **Prompts e avisos vão a stderr**, stdout só tem dado. Segredo emitido (`agents enrollment-grants issue`, `service-accounts tokens issue`): sem TTY e sem `--secret-out` e sem `--output json` explícito é **código 11 antes de enviar** (o valor se perderia); `--secret-out` recusa arquivo existente **antes** de enviar.
9. **`--wait`** consulta o estado final em 4 operações: `collections create` (todas as tarefas finais), `discovery runs create`, `port-checks create` e `policies simulate`. Em outra operação aceita (`problem-reports create`, `schedules run`, `topology refresh`) é uso inválido (2), nada enviado. Final = `completed`/`partial`/`failed`/`cancelled`/`expired`/`uncertain`; só `completed` sai com 0, o resto e o tempo esgotado saem com **12**.
10. **`login` cria o perfil** quando `--server` é dado e o perfil não existe; só guarda o **token da sessão** (nunca a senha nem o TOTP) com a origem e `expires_at`. `logout` apaga a credencial local **mesmo se o SERVER não responder** (avisa em stderr; código 0).
11. **`doctor`/`status`**: o `api-client` não expõe `GET /healthz/ready` nem o cabeçalho `Date`; o `status` usa o handshake `GET /api/v1`, e o `doctor` marca `clock` como `skipped` (`date_header_unavailable`). O código de saída do `doctor` é o da primeira falha (3, 4, 9, 10), 0 se só há `ok`/`warn`/`skipped`.
12. **Sem cor**: `--no-color` é aceito e não faz nada (a saída nunca usa cor; o estado leva rótulo textual `[OK]`/`[ALERTA]`/`[CRIT]`/`[FALHA]`/`[INCERTO]`). Datas `*_unix_seconds` aparecem em ISO 8601 UTC com `Z` no texto; o JSON mantém o número do SERVER. No JSON, DEL, C1 e os caracteres invisíveis/bidi saem como `\uXXXX`.
13. **Ajuda das operações** é o `summary` da OpenAPI (inglês); mensagens, ajuda dos comandos locais e erros da CLI em português; os **erros de uso do `clap` saem em inglês e em texto** mesmo com `--output json` (código 2).

### Provado (executado)

Todos em 11/11/2026, Windows 11, `CARGO_TARGET_DIR=C:/tarantula-target-e3`, banco descartável em loopback pelo `tools/verificar.py`:

- `python -X utf8 tools/verificar.py run --suites cli/lib,cli/offline,cli/coverage,cli/binary,cli/schemas,cli/download,cli/live`: **fmt ok, clippy(cli) ok, 42 passaram, 0 falharam, 0 ignorados** (10 lib + 5 coverage + 14 offline + 3 binary + 4 schemas + 1 download + 5 live). `cargo fmt --all -- --check`: sem diferenças.
- **Códigos de saída**: um teste por linha da tabela. `400/413/415/422` ⇒ 3, `401` ⇒ 4, `403` ⇒ 5, `404/410` ⇒ 6, `409/412/428` ⇒ 7, `429` (com `Retry-After` acima do teto de espera) ⇒ 8 e o número no JSON, `5xx` ⇒ 9, SERVER parado (porta fechada) ⇒ 9, JSON mutilado ⇒ 10, redirecionamento ⇒ 10 **sem enviar nada ao destino**, corpo que não é Problem ⇒ 10 sem repassar o texto, sem TTY e sem `--yes` ⇒ 11, `--wait` com final `failed` ⇒ 12 (com `completed` ⇒ 0), `--all` com teto ⇒ 13, uso inválido ⇒ 2, `--version`/`--help` ⇒ 0. Contra o **SERVER real**: `401`, `403` (leitor), `404`, `409` (`site_name_exists`), `412` (com **nada alterado**), `400/422`, SERVER parado ⇒ 9.
- **Sem segredo em `argv`**: (a) teste estático da árvore (`no_argument_takes_a_secret_value`, lista de exceções vazia; só `*-stdin` booleano e `*-file`/`*-out` com caminho; identificador posicional `token-id` é de registro, não segredo); (b) **varredura do processo** em execução: o token entra por `--token-stdin`, o SERVER falso o recebe em `Authorization`, e a linha de comando lida via `Win32_Process.CommandLine` **não o contém**; **controle positivo**: o mesmo observador **acha** o segredo num processo auxiliar que o recebeu como argumento; (c) `--set password=…` e as 8 chaves de segredo testadas ⇒ 2, nada enviado, e o valor não volta na mensagem.
- **Sem TTY**: nunca pergunta (`asked` falso em todos os cenários sem TTY e também sem credencial **com** TTY: a CLI orienta `login`, não abre prompt); sem credencial ⇒ 4 sem enviar nada; `--token-file`/`--token-stdin` rodam; duas linhas em `--token-stdin` ⇒ 3; `login`, `account password change`, `users create` ⇒ 11; com a entrada fechada o **binário** nunca bloqueia.
- **Credencial**: DPAPI — o *blob* **não** contém o token plantado e o texto de controle **contém**; *blob* adulterado ⇒ recusado; sessão e token de serviço guardados e usados; **a credencial emitida para a origem A nunca vai à B** (código 3, 0 conexões em B; controle: para A vai); `profiles.json` sem o token; `token forget` ⇒ depois 4. Contra o SERVER real: `login` por prompt mascarado (só a senha e o TOTP são perguntados), `whoami`, `sites list` com a credencial guardada, TOTP errado ⇒ 4 sem alterar a credencial guardada, `logout` ⇒ o **SERVER passa a recusar o token antigo** (401).
- **TOTP gerado no cliente**: `users create` (SERVER real) mostra o segredo base32 e a URI `otpauth://` **uma vez** em stderr, nunca no JSON; o **login do usuário novo com o código desse segredo passa** (o SERVER registrou exatamente o que foi mostrado); `account password change` ⇒ o SERVER encerra todas as sessões (o `whoami` seguinte dá 4), a senha antiga deixa de servir e a nova serve.
- **Saída**: golden de `sites get` (JSON byte a byte); toda saída valida contra `schema/*.json` (`result`, `list`, `accepted`, `empty`, `error`, `whoami`, `doctor`), com um validador de teste que **rejeita** tipo errado, campo a mais e campo faltando; erro em stderr com stdout vazio; `ndjson` com uma linha por item; `--all` em três páginas (2+2+1) sem repetir nem pular, **no falso e no SERVER real** (5 sites com `--limit 2`); `--max-items 3` ⇒ `truncated:true` e 13; tabela em TTY com `ID`/`STATE`, rótulo `failed [FALHA]` e data em ISO 8601 UTC.
- **Sanitização**: um nome com `ESC ] 52 ; c ; … BEL`, `ESC [ 2 J`, CSI de 8 bits (U+009B) e bidi U+202E fica **inerte** em texto e **escapado** em JSON (o JSON preserva o texto exato); controle positivo: o texto cru contém o ESC.
- **Idempotência e `If-Match`**: duas chamadas com a mesma `--idempotency-key` ⇒ **um** efeito (SERVER real), a mesma chave com outro corpo ⇒ 7; `sites update` com a revisão antiga ⇒ 7/412 e o nome **não muda**; sem `--if-match` ⇒ 2 e nada enviado.
- **Confirmações**: `sites delete` sem `--yes` e sem TTY ⇒ 11 e nada enviado; com TTY, `n` ⇒ 11, `s` ⇒ enviado; `--yes` ⇒ enviado. `changes confirm`: **`--yes` não dispensa**: palavra errada ⇒ 11 e **nenhum POST**; sem TTY (mesmo com `--yes`) ⇒ 11; com `CONFIRMAR` o POST sai com o TOTP do prompt no corpo.
- **Segredo emitido uma vez**: sem TTY e sem destino ⇒ 11 e **nada enviado**; `--secret-out` grava o valor em arquivo novo e a saída **não** o tem; arquivo existente ⇒ 3 **antes** de enviar; resposta repetida (`null`) ⇒ "não pode ser exibido de novo" e nada na saída.
- **Download**: `assets export` num terminal sem `--out` ⇒ 11 e nada enviado; num pipe os bytes vão para stdout; `--out` cria arquivo novo e **não toca** o que existe (3).
- **Organização por nome**: nome sem distinção de caixa resolvido por `organizations list` (a rota do pedido usa o ID); nome desconhecido ⇒ 6.
- **Token de serviço (SERVER real)**: conta e token emitidos, `whoami` ⇒ `kind: service_token`, `sites list` roda sem TTY, `sites create` ⇒ 403 ⇒ 5 (leitor), `token store` + uso pelo perfil.
- **Cobertura**: toda `operationId` da OpenAPI tem comando, despacho e linha em `parity.json` (257); o método, o `2xx` e a quantidade de ids de caminho da tabela conferem com a OpenAPI; toda folha da árvore está no manifesto e todo comando do manifesto existe na árvore; `Command::debug_assert` do `clap` passa; nenhum nome é folha e ramo.

### Mutações (8, só predicados de segurança): todas mortas

Cada uma aplicada sozinha, a suíte indicada rodada, arquivo restaurado e conferido por SHA-256 (idêntico), 11/11/2026:

| # | Mutação | Morta por |
|---|---|---|
| M1 | aceitar `--password VALOR` (login) | `no_argument_takes_a_secret_value` |
| M2 | ler o token de `TARANTULA_TOKEN` | `token_and_password_variables_are_never_read_only_the_token_file_path_is` |
| M3 | o predicado de modo aceita permissão larga (`mode_is_private` sempre verdadeiro) | `store::tests::only_a_mode_without_group_or_other_bits_is_private` |
| M4 | enviar a credencial à origem errada (origem ignorada) | `a_credential_stored_for_one_origin_is_never_sent_to_another` |
| M5 | `--yes` dispensa o `CONFIRMAR` de `changes confirm` | `confirming_a_change_always_needs_the_typed_word_and_yes_does_not_waive_it` |
| M6 | imprimir o segredo emitido mesmo com `--secret-out` | `an_issued_secret_is_delivered_once_and_never_on_a_replay` |
| M7 | deixar o ESC passar ao terminal (`clean` sem sanitizar) | `render::tests::hostile_text_is_inert_in_human_and_escaped_in_json` e `text_from_the_server_is_inert_in_human_output_and_escaped_in_json` |
| M8 | mapear 409 para o código 0 | `error::tests::every_problem_status_has_the_exit_code_of_the_table` e `every_http_status_has_the_exit_code_of_the_contract_and_stdout_stays_empty` |

**Não mutado (declarado):** a criação do arquivo de credencial com modo largo (a **M3 do contrato**) vive em código `#[cfg(unix)]` que **não compila neste ambiente** (ver abaixo); a M3 acima prova o predicado, não a criação com `O_EXCL` e modo `0600`. Os de `--wait` e de `--all` (a lógica de espera e de truncar) têm teste, não mutação.

### Não provado, impedido, dívidas e limites declarados

- **Unix não foi compilado nem executado** (só Windows; sem o alvo `x86_64-unknown-linux-gnu` instalado e sem Rust no WSL). Isso vale para o armazenamento em **arquivo 0600/diretório 0700** (`O_EXCL`, `O_NOFOLLOW`, `geteuid`), a recusa de leitura com modo largo (o teste `the_file_store_is_born_private_and_a_wide_mode_is_refused` e o da varredura de `/proc/<pid>/cmdline` existem em `#[cfg(unix)]` e **não rodaram**), `systemd-creds` (**nunca** executado; sem `systemd` aqui) e o `--token-file` com modo largo ⇒ recusado. **Antes do aceite: rodar a suíte `cli` em Linux (WSL ou contêiner com Rust)** conforme [CLI-LINUX-VERIFICACAO](../../desenvolvimento/CLI-LINUX-VERIFICACAO.md); o código foi revisto à mão (duas vezes: autor e Sênior/CLI2), não verificado.
- **ACL no Windows** do `--token-file`, de `--secret-file` e do destino de `--secret-out`: **não examinada, e o contrato agora diz isso** (decisão do Gerente na revisão do Sênior: melhor esforço, sem ACL). O `--secret-out` nasce com a ACL herdada da pasta. O armazenamento da credencial no Windows é DPAPI, não depende de ACL.
- **Memória**: o `Secret` e o `Zeroizing` zeram o que controlam, mas o token e o TOTP passam por `String`/`serde_json::Value` (o corpo com `totp_code`) e pelos *buffers* de `hyper`/`rpassword` que **não** são zerados (limite declarado como no `api-client`). DPAPI e arquivo 0600 não protegem de código rodando como o mesmo usuário.
- **Sessão ociosa**: 15 min de inatividade ⇒ 401 ⇒ 4 com a mensagem "sem credencial/execute `tarantula login`"; a mensagem não distingue sessão vencida de ausente (o `expires_at` guardado não é consultado antes de enviar).
- **Colunas da tabela em texto** são genéricas (id, nome, título, estado, status... primeiro; até 6 campos escalares preenchidos), não curadas por comando como o contrato prevê; o `--output json` tem tudo.
- **Tipos × SERVER** (herdado do T3): a CLI usa os modelos tipados; só os modelos exercitados por `live.rs`/testes de fio foram vistos de verdade (Site, Asset, Account, ServiceAccount/Token, Identity, as configurações lidas, e os de descoberta/verificador de portas só por falso). Um modelo errado de outra área só aparece quando a operação for usada; a CLI então responde 10 (`malformed_response`).
- **Erros de `clap`** em inglês e sempre em texto; `--output json` não os embrulha.
- **`status` não chama `/healthz/ready`**; **`doctor` não confere o relógio** (ver decisão 11).
- **Sem `tarantula tui`**; **`parity.json` sem a coluna `tui` para 33 operações** (decisão 3).
- **`--all` junta só `data` e `next_cursor`**: se o SERVER pusesse outros membros numa página, `--all` os descartaria (hoje nenhum).
- **Modo 0600 do `--secret-out` em Unix**: há asserção em `#[cfg(unix)]` no teste do segredo emitido (escrita, **não executada**); lista de verificação em [CLI-LINUX-VERIFICACAO](../../desenvolvimento/CLI-LINUX-VERIFICACAO.md).
- `cargo deny` sem `deny.toml` e `cargo audit` ausente (ver P-01); os 7 avisos RUSTSEC de dependências existentes ficam para o Gerente (afetam o `api-client` e o SERVER também).

### Revisão do Sênior (CLI2)

Correções do achado do Sênior sobre a CLI (11/11/2026, Windows, `CARGO_TARGET_DIR=C:/tarantula-target-e3`). Sem dependência nova (a feature `signal` do `tokio` **não** foi ligada, ver "Ctrl-C"), sem migração.

| # | Achado | Correção | Prova |
|---|---|---|---|
| A2 (média) | `is_tty()` exige stdin **e** stdout: `assets export < /dev/null` num terminal mandava bytes crus do SERVER (OSC 52 vindo de nome de ativo) à tela | `Io::stdout_is_tty()`; download/exportação decidem **só** pela saída padrão | `download.rs::the_output_stream_decides_not_the_input_…` (stdin comum + stdout terminal ⇒ 11 e nada enviado; **controle positivo**: stdin terminal + stdout em pipe ⇒ os bytes vão). M1 |
| A3 | `--secret-out` era checado por `exists()` e criado **depois** da emissão: link simbólico quebrado, pasta sem escrita ou disco cheio perdiam o valor já emitido | `SecretOut::reserve` cria o arquivo com `O_EXCL` (0600 em Unix) **antes** de enviar; `commit` grava e `fsync`; `Drop` apaga se o pedido falha, se a resposta é repetida (`null`) ou se a gravação falha; falha de gravação após a emissão ⇒ erro com o **ID para revogar** (`enrollment-grants revoke ID`; `service-accounts tokens revoke CONTA ID`), nunca o valor | `offline.rs::the_secret_destination_is_reserved_…` (diretório e pasta ausente ⇒ 3 e 0 pedidos; `403` ⇒ destino não sobra; replay ⇒ não sobra arquivo vazio; **controle positivo** com sucesso; Unix: link quebrado e modo 0600, **não executados**); unitários `app::tests::*` (gravação que falha: ID sim, valor não, arquivo removido; controle positivo). M2, M3 |
| A4 | o contrato dizia "ACL só do usuário" no Windows, o código nunca a examinou (`strict_acl` sem uso) | **contrato emendado** (`06-T4`, `CONTRATO-CLI` regra 3): Windows é melhor esforço **sem exame de ACL**; parâmetro `strict_acl` removido de `read_private` | compila; o parâmetro não existe mais |
| A5 | segredo montado por root (Kubernetes/Docker) era recusado; `rename` sem `fsync` do diretório; `logout` | `owner_is_trusted`: dono = usuário **ou root (uid 0) só em arquivo dado de fora** (`--token-file`/`--secret-file`); o armazenamento próprio (`profiles.json`, credenciais) continua só do usuário; `fsync` do diretório após o `rename` (Unix); `logout` apaga (remove) e a doc registra que **não sobrescreve** | `store::tests::only_the_user_or_root_for_a_mounted_secret_owns_a_secret_file` (função pura: roda no Windows). M4. O `fsync` do diretório é `cfg(unix)`: **não executado** |
| A6 | `OutcomeUnknown` mandava repetir "com --idempotency-key" mesmo sem chave/flag | `report_for(can_repeat_with_key)`: só manda repetir com a chave quando **há chave e o comando tem o flag**; senão diz para consultar o recurso (`get`/`list`) antes de repetir | `offline.rs::an_unknown_outcome_only_says_…` (`sites delete` ⇒ chave e flag; `collections cancel` ⇒ sem chave, "consulte o recurso"); unitário `error::tests::an_unknown_outcome_tells_…` (chave sem flag e os 3 casos negativos). M5 |
| A7 | `login` com perfil existente e `--server` diferente herdava CA e organização antigos | `Ctx::client` só herda CA/organização do perfil quando a **origem** é a mesma (`same_origin`); `login` descarta-os (grava `--ca-file`/`--organization` só se informados) e imprime em stderr a **origem** e o aviso **antes** do prompt da senha | `offline.rs::login_to_another_server_…` (perfil com CA inexistente: com o CA herdado o login nem começaria; organização e CA nulos no `profiles.json`; `err_seen` mostra a origem e o aviso **antes** de "Senha"; **controle positivo**: mesma origem mantém a organização e não avisa). M6 |
| A8 | `confirm_change` mostrava o resumo sem comparar com `--if-match`; `--out` escrevia direto no destino | `confirm_change` compara o ETag do resumo lido com `--if-match` e, divergente, sai com **7 sem enviar e sem perguntar** (sem ETag: falha fechada); `--out` grava em `.NOME.PID.part` ao lado, `fsync` e só então `rename` (existente continua intocado; conferido antes do pedido **e** de novo antes do `rename`); a cópia que cai remove o temporário | `offline.rs::a_change_that_moved_since_if_match_…` (o controle positivo é o teste existente com `--if-match 1` = ETag 1); `download.rs::a_transfer_that_stops_early_leaves_no_file_with_the_final_name` (`content-length` 100, 10 entregues: nada com o nome final nem `.part`; **controle positivo**: inteira ⇒ só o arquivo final). M7, M8 |
| A1 | o código `cfg(unix)` nunca compilou | **não** instalei o alvo Linux (rede). Lista executável em [CLI-LINUX-VERIFICACAO](../../desenvolvimento/CLI-LINUX-VERIFICACAO.md). Achados **por leitura**: (a) `read_file` abria um FIFO sem `O_NONBLOCK` (travava): acrescentado, o FIFO cai em "não é arquivo regular"; (b) o controle positivo da varredura de `/proc/<pid>/cmdline` (`sh -c 'sleep 8 # SEGREDO'`) **falharia** porque o `sh` faz `exec` do `sleep` e o segredo some do `cmdline`: agora `sh -c 'sleep 8; exit 0' aux SEGREDO`; (c) novo teste `cfg(unix)` de symlink de arquivo/diretório e de modo/dono; (d) segredo de Kubernetes montado é **symlink** e continua recusado (`O_NOFOLLOW`, por desenho): documentado | não compilado nem executado em Unix |

**Ctrl-C (A8, "se couber"): não coube.** O contrato (código 11 no Ctrl-C) exigiria um tratador de sinal no `main`; os prompts usam leitura **bloqueante** (`rpassword`, `read_line`) na própria *thread* do `tokio` (`current_thread`), então com o tratador instalado o Ctrl-C num prompt **pararia de funcionar até o Enter** (hoje o sistema encerra o processo na hora). Sem o tratador o Ctrl-C encerra pelo sistema (Unix 130; Windows `STATUS_CONTROL_C_EXIT`), **sem** deixar arquivo curto com o nome final (o temporário `.part` pode sobrar, oculto) e sem código 11. Dívida: o tratador exigiria prompts em `spawn_blocking`; decisão do Gerente.

**Mutações (8, todas mortas)**, cada uma aplicada sozinha, suítes `--lib --test offline --test download` rodadas, arquivo restaurado e conferido por SHA-256 (idêntico): M1 (download pela entrada em vez da saída), M2 (reserva de `--secret-out` nunca sai do disco), M3 (mensagem de falha de gravação imprime o valor), M4 (root aceito como dono em qualquer arquivo), M5 (manda repetir com a chave sem o flag), M6 (`same_origin` sempre verdadeiro), M7 (`confirm_change` ignora a revisão), M8 (download que cai deixa o temporário). A primeira M5 (forçar `true` no `try_contains_id` do `run`) **sobreviveu** e é um mutante **equivalente**: a chave só existe se a operação a declara, então "chave sem flag" não acontece de ponta a ponta; o predicado ficou testado na função (`report_for`) e a M5 passou a ser essa.

**Executado:** `python -X utf8 tools/verificar.py run --suites cli/lib,cli/offline,cli/coverage,cli/binary,cli/schemas,cli/download,cli/live`: `fmt ok, clippy(cli) ok, cli/lib passou 14, cli/compartilhado(6) passou 38; RESUMO: VERDE | passou 52, falhou 0, ignorado 0` (lib 10 → 14; +4 offline, +2 download; banco descartável do script, `live.rs` incluso). **Não executado/impedido:** tudo `cfg(unix)` (compilação, clippy no alvo Linux, `fsync` do diretório, modo `0600` do `--secret-out`, link quebrado, FIFO, dono root/outro, `systemd-creds`, `environ`): sem o alvo Linux e sem rede para instalá-lo.

**Dívidas novas:** (1) `--secret-out` no Windows herda a ACL da pasta (sem exame de ACL; decisão A4); (2) TOCTOU residual do `--out`: um arquivo criado **entre** a segunda conferência e o `rename` é sobrescrito (no Windows `rename` substitui; `std` não tem `renameat2(RENAME_NOREPLACE)`); (3) Ctrl-C (acima); (4) Ctrl-C durante o pedido de uma emissão com `--secret-out` perde o valor sem imprimir o ID (o processo morre); (5) a hipótese do `env_clear` do `systemd-creds` (checklist, item 6).
