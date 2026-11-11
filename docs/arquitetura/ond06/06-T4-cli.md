> Parte do [CONTRATO-CLI](../CONTRATO-CLI.md) (índice, matriz de permissões, regras transversais, arquivos compartilhados e perguntas abertas). Um arquivo por tarefa: trilhas paralelas editam arquivos diferentes. **Rascunho (06-T1); nada implementado. Revisão do Sênior sim (armazenamento da credencial, segredo em `argv`): ainda não feita.**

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
| `--token-file CAMINHO` / `TARANTULA_TOKEN_FILE` | arquivo com o token; em Unix, **recusado** se o modo tem bits de grupo/outros; em Windows, a ACL deve ser só do usuário (melhor esforço; recusa se `Everyone`/`Users` têm leitura) |
| credencial **armazenada** do perfil | resultado de `tarantula login` (sessão humana) ou de `tarantula token store` (token de serviço) |
| (nenhuma) | sem TTY ⇒ código 4 `no_credential`, **sem perguntar**; com TTY ⇒ orienta `tarantula login` (não abre prompt sozinho) |

- **Não há variável de ambiente para o token, a senha nem o TOTP** (DEC-046/047/048/050; Pergunta 1): variável de ambiente vaza por `/proc/<pid>/environ`, por herança em processo filho e por *crash dumps*. Só `TARANTULA_TOKEN_FILE` (um **caminho**, não o segredo) e `TARANTULA_PROFILE`/`TARANTULA_SERVER`.
- **`login`** exige TTY: pede *login* (eco), *senha* (mascarada) e *código TOTP* (mascarado); chama `POST /auth/login` com `X-Client-Info`; guarda **somente o token de sessão** (nunca a senha nem o TOTP) com a origem e `expires_at` (8 h). A sessão segue a política do SERVER (15 min de inatividade, 8 h absolutas, DEC-061): comando após inatividade ⇒ `401` ⇒ código 4 com a mensagem "sessão expirada: execute `tarantula login`". `logout` chama `POST /auth/logout` e **apaga a credencial local mesmo se o SERVER não responder** (avisa).
- **Perfis:** arquivo não secreto `profiles.json` (`%APPDATA%\Tarantula\cli\` no Windows; `$XDG_CONFIG_HOME/tarantula/` ou `~/.config/tarantula/` em Linux), modo `0600` também (não é segredo, mas adulterar o endereço do SERVER é um vetor de desvio de token): `{"version":1,"default":"prod","profiles":{"prod":{"server":"https://…","ca_file":null,"organization":"<id>","credential_store":"dpapi|file|systemd-creds"}}}`. **A credencial armazenada leva dentro a origem para a qual foi emitida**; a CLI **recusa** enviá-la a outra origem (profile adulterado ⇒ erro, código 3, sem requisição).
- **Armazenamento protegido (P-60, provisório):**
  - **Windows:** `credentials.dat` cifrado com **DPAPI** (`CryptProtectData`, escopo `CurrentUser`, `CRYPTPROTECT_UI_FORBIDDEN`, entropia fixa do aplicativo) via `windows-sys` (a mesma crate e a mesma forma do `key_provider.rs` do AGENT). `file` não é oferecido no Windows.
  - **Linux:** `credentials.json` em diretório `0700`, criado com `O_CREAT|O_EXCL` e modo `0600` desde a criação (nunca existe com modo mais largo), **leitura recusada** se o modo/proprietário estiver fora do esperado (`credential_store_insecure`, código 4). Opcional, por perfil, `systemd-creds`: a CLI chama `systemd-creds encrypt|decrypt` **sem shell**, `env_clear`, caminho absoluto resolvido, segredo por stdin/stdout; se o perfil o escolhe e ele não existe ou falha ⇒ erro (**nunca** cai silenciosamente em arquivo).
  - macOS (futuro): como Linux. Sem serviço de chaveiro; sem crate de keyring.
  - Conteúdo apagado ao `logout`; `Debug`/`Display` redigidos; nada de segredo em log, mensagem de erro ou arquivo temporário (a escrita é *atomic replace* por rename no mesmo diretório; o temporário nasce `0600`).

### Segredos nunca em `argv`

- **Nenhum *flag* aceita o valor de senha, TOTP, segredo de credencial ou token.** Existem só os de **fonte**: `--password-stdin`, `--secret-stdin`, `--secret-file CAMINHO`, `--token-stdin`, `--token-file CAMINHO`; sem eles, o **prompt mascarado** do TTY (`rpassword`). `--*-stdin` lê **uma** linha e recusa mais de uma; `--*-file` lê arquivo regular de até 64 KiB com as mesmas verificações de permissão.
- **Teste estático** sobre a árvore do `clap`: nenhum argumento cujo nome contenha `password`, `secret`, `token`, `totp`, `private` ou `community` pode ser um valor textual (só booleano `*-stdin` ou caminho `*-file`); a lista de exceções é vazia.
- **Teste de processo** (varredura de `ps`, T8): a CLI roda contra um SERVER de laboratório com os segredos por stdin; durante a execução um observador lê a linha de comando do processo (`/proc/<pid>/cmdline` no Linux; `Win32_Process.CommandLine` no Windows) e **não pode achar** o segredo; **controle positivo**: um processo auxiliar recebendo o mesmo segredo por argumento **é** achado pelo mesmo observador.
- O **segredo de TOTP novo** de `users create`/`account totp rotate` é **gerado no cliente** (`totp-rs`, `gen_secret`, 160 bits) e mostrado **uma vez** no TTY (segredo em base32 e URI `otpauth://`; sem QR na v1: crate nova); pede o código de confirmação ao vivo; nunca vai a arquivo nem a saída JSON.
- Operações que **devolvem** segredo (`agents enrollment-grants issue`, `service-accounts tokens issue`): em TTY, o valor aparece uma vez, com o aviso de que não será exibido de novo; sem TTY, vai para stdout **só** com `--output json` explícito ou para um arquivo novo `0600` por `--secret-out CAMINHO` (recusa se já existe). Sai com um aviso em stderr. Replay (`null`) é mostrado como "o valor não pode ser exibido de novo".

### TTY × não-TTY

- Detecção por `std::io::IsTerminal` (stdin **e** stdout). **Sem TTY a CLI nunca pergunta.** O que precisaria de pergunta falha com **código 11** e uma mensagem que diz o que faltou (`--yes`, `--password-stdin`…).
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
| `tarantula.cli.error/v1` (**stderr** em `json`) | qualquer falha | `{"schema":"…/error/v1","exit_code":7,"status":409,"code":"…","title":"…","detail":"…","errors":{…}\|null,"retry_after_seconds":null\|N,"outcome_unknown":false,"idempotency_key":null\|"…"}`; stdout fica vazio |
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

A tabela cobre todos os `status` que a OpenAPI emite hoje (`400 401 403 404 409 410 412 413 415 422 428 429 502 503`, contados em 11/11/2026 sobre `responses`; `502` entra em 9). **Falha ambígua**: o JSON de erro leva `outcome_unknown:true` e a `idempotency_key`; a pessoa repete com `--idempotency-key` para obter o mesmo efeito. Teste: cada código provocado contra o SERVER real, um por linha da tabela.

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
| `revokeUserSessions` | DELETE `/users/{userId}/sessions` | `tarantula users sessions revoke --all` | `users.detail:confirm` | D |  |
| `revokeUserSession` | DELETE `/users/{userId}/sessions/{sessionId}` | `tarantula users sessions revoke` | `users.detail:confirm` | D |  |
| `getRoleCatalog` | GET `/roles` | `tarantula roles list` | `settings.organizations:list` | D |  |
| `getInstanceSettings` | GET `/instance` | `tarantula instance get` | `settings.general:view` | D |  |
| `changeInstanceSettings` | PATCH `/instance` | `tarantula instance set` | `settings.general:form` | D |  |
| `getPasswordCheckSettings` | GET `/password-check` | `tarantula password-check get` | `settings.general:view` | D |  |
| `changePasswordCheckSettings` | PATCH `/password-check` | `tarantula password-check set` | `settings.general:form` | D |  |
| `getOrganizationPasswordCheck` | GET `/o/{o}/password-check` | `tarantula organizations password-check get` | `settings.organizations:view` | R |  |
| `changeOrganizationPasswordCheck` | PATCH `/o/{o}/password-check` | `tarantula organizations password-check set` | `settings.organizations:form` | R |  |
| `getRecoveryMaterialState` | GET `/recovery-material` | `tarantula recovery-material status` | `settings.security:view` | D |  |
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
| `getAssetRestTrust` | GET `/o/{o}/assets/{assetId}/rest-trust` | `tarantula assets rest-trust get` | `devices.resttrust:view` | R |  |
| `setAssetRestTrust` | PUT `/o/{o}/assets/{assetId}/rest-trust` | `tarantula assets rest-trust set` | `devices.resttrust:doc` | R |  |
| `revokeAssetRestTrust` | DELETE `/o/{o}/assets/{assetId}/rest-trust` | `tarantula assets rest-trust revoke` | `devices.resttrust:confirm` | R |  |
| `listAgents` | GET `/o/{o}/agents` | `tarantula agents list` | `settings.agents:list` | R |  |
| `getAgent` | GET `/o/{o}/agents/{agentId}` | `tarantula agents get` | `settings.agents:view` | R |  |
| `updateAgent` | PATCH `/o/{o}/agents/{agentId}` | `tarantula agents update` | `settings.agents:form` | R |  |
| `getAgentBindings` | GET `/o/{o}/agents/{agentId}/bindings` | `tarantula agents bindings` | `settings.agents:list` | R |  |
| `getAgentLogs` | GET `/o/{o}/agents/{agentId}/logs` | `tarantula agents logs show` | `alerts.agent-logs:list` | R |  |
| `downloadAgentLogs` | GET `/o/{o}/agents/{agentId}/logs/download` | `tarantula agents logs download` | — | R | E-TUI-1 |
| `listProblemReports` | GET `/o/{o}/problem-reports` | `tarantula problem-reports list` | `reports.problem:list` | D |  |
| `createProblemReport` | POST `/o/{o}/problem-reports` | `tarantula problem-reports create` | `reports.problem:form` | D |  |
| `getProblemReport` | GET `/o/{o}/problem-reports/{reportId}` | `tarantula problem-reports get` | `reports.problem:view` | D |  |
| `downloadProblemReport` | GET `/o/{o}/problem-reports/{reportId}/download` | `tarantula problem-reports download` | — | D | E-TUI-1 |
| `listOrganizationAuditEvents` | GET `/o/{o}/audit-events` | `tarantula audit list` | `settings.activity:list` | R |  |
| `listAuditEvents` | GET `/audit-events` | `tarantula audit list --installation` | `settings.activity:list` | D |  |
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
| `listScheduleExecutions` | GET `/o/{o}/schedules/{scheduleId}/executions` | `tarantula schedules executions` | `schedules.detail:list` | R |  |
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
| `previewExistingChange` | POST `/o/{o}/changes/{changeId}/preview` | `tarantula changes preview ID` | `compliance.changes:view` | R |  |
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
| `listServiceAccounts` | GET `/o/{o}/service-accounts` | `tarantula service-accounts list` | `settings.service-accounts:list` | D | (nova, T2) |
| `createServiceAccount` | POST `/o/{o}/service-accounts` | `tarantula service-accounts create` | `settings.service-accounts:form` | D | (nova, T2) |
| `getServiceAccount` | GET `/o/{o}/service-accounts/{serviceAccountId}` | `tarantula service-accounts get` | `settings.service-accounts:view` | D | (nova, T2) |
| `updateServiceAccount` | PATCH `/o/{o}/service-accounts/{serviceAccountId}` | `tarantula service-accounts update` | `settings.service-accounts:form` | D | (nova, T2) |
| `revokeServiceAccount` | DELETE `/o/{o}/service-accounts/{serviceAccountId}` | `tarantula service-accounts revoke` | `settings.service-accounts:confirm` | D | (nova, T2) |
| `adoptServiceAccount` | POST `/o/{o}/service-accounts/{serviceAccountId}/adopt` | `tarantula service-accounts adopt` | `settings.service-accounts:secret` | D | (nova, T2) |
| `listServiceAccountTokens` | GET `/o/{o}/service-accounts/{serviceAccountId}/tokens` | `tarantula service-accounts tokens list` | `settings.service-accounts:list` | D | (nova, T2) |
| `issueServiceAccountToken` | POST `/o/{o}/service-accounts/{serviceAccountId}/tokens` | `tarantula service-accounts tokens issue` | `settings.service-accounts:secret` | D | (nova, T2) |
| `getOwnServiceToken` | GET `/auth/service-token` | `tarantula whoami` | `settings.security:view` | T | (nova, T2) |
| `revokeServiceAccountToken` | DELETE `/o/{o}/service-accounts/{serviceAccountId}/tokens/{tokenId}` | `tarantula service-accounts tokens revoke` | `settings.service-accounts:confirm` | D | (nova, T2) |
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
