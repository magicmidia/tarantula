> Parte do [CONTRATO-CLI](../CONTRATO-CLI.md) (índice, matriz de permissões, regras transversais, arquivos compartilhados e perguntas abertas). Um arquivo por tarefa: trilhas paralelas editam arquivos diferentes. **Contrato (06-T1) e implementação do SERVER (06-T2, ver "Implementação" no fim). Revisão do Sênior obrigatória (autenticação, RLS, isolamento entre organizações, segredo): ainda não feita.**

## Contas de serviço e tokens (06-T2)

Fontes: ARQUITETURA ("WEB e CLI/TUI usam sessões opacas revogáveis; automação tem identidade de serviço com escopo, validade e revogação próprios", "Identidade de serviço WEB não permite inventar operador"), DEC-029/033/034/041/060/067/070/071/074/105/118/121/126 #4/130, roadmap 3.6 (06-T2: token só uma vez, hash em repouso, escopo nunca excede o papel, revogação, expiração, IDOR, limite de taxa), `src/auth.rs` (`authenticate_unrestricted`, `bearer_hash`, `set_context`), `src/authorization.rs` (`catalog!`, `role_rule`, `require`, `Subject`), `src/sessions.rs`, migração `0045_operator_grants.sql`, 04-T5/T7 (`consume_totp_step`, `reauth_throttles`). Código novo: `Tarantula-SERVER/src/service_accounts.rs`, migração `0500_service_accounts.sql`, `tests/service_accounts.rs`, `tests/service_access_contract.rs`. Decisões do responsável pendentes: **P-61** e Perguntas 5 a 10 do [índice](../CONTRATO-CLI.md#perguntas-abertas) (o contrato adota a recomendação como provisória).

### Princípios

- **Modelo delegado ao dono (P-61, provisório).** A conta de serviço é uma **credencial nomeada, vinculada a uma organização e ao Administrador que a criou (o *dono*)**, que atua *como esse administrador, restrita*. Poder efetivo de cada requisição = `papel da conta` ∩ `escopos do token` ∩ `o que o dono pode agora` (papel atual e **grants atuais do dono**). Assim "**um token nunca tem mais poder que seu criador**" vale por construção e ninguém consegue, por meio de uma conta, operar equipamento sem grant (DEC-126 #4: o grant é o do dono, concedido por **outro** administrador).
- **Uma organização por conta, nunca global.** O token nunca é Administrador global, nunca atravessa organização: organização alheia responde `404`, igual a organização inexistente (IDOR).
- **Fechado por padrão.** O token só alcança rotas `/organizations/{o}/…` da **própria** organização e só as não marcadas como de uso humano; todo o resto responde `403 service_token_not_allowed` (camada própria, ver "Fechamento por rota").
- **Segredo só no ato da emissão.** O valor do token aparece **uma única vez**, na resposta que o emite; o SERVER guarda só o hash; repetição da mesma `Idempotency-Key` devolve metadados com `token: null` (precedente: `issueAgentEnrollmentGrant`); perdeu, revoga e emite outro.
- **Validade obrigatória e curta**, sem renovação: renovar é emitir outro token (novo ato, novo TOTP, nova auditoria); reinício, retransmissão e relatório tardio não estendem nada (DEC-035/036; [LICOES](../../desenvolvimento/LICOES-REVISAO.md) 7).
- **Humano na emissão.** Emitir e adotar exigem sessão humana **com TOTP** (Pergunta 5): token nunca cria, altera, adota nem revoga conta ou token.
- **Falha fechada.** Dono suspenso, vínculo do dono revogado, dono que deixou de ser Administrador da organização, organização suspensa, conta revogada, token expirado ou revogado: nenhuma operação. Sem "provavelmente válido".

### Token

| Item | Regra |
|---|---|
| Formato | `tsa_` + 64 hexadecimais minúsculos (32 bytes de `ring::rand::SystemRandom`); 68 caracteres. O prefixo distingue de sessão (64 hex, `bearer_hash` atual) e permite varredura de segredo; **não** carrega o `id` da conta nem a organização. |
| Cabeçalho | `Authorization: Bearer tsa_…`, o mesmo esquema `bearerAuth` da OpenAPI (a descrição passa a dizer "sessão ou token de serviço"). Sessão e token nunca se confundem: forma inválida, desconhecido, expirado, revogado ou de dono inativo respondem o **mesmo** `401` (sem oráculo). |
| Em repouso | `token_hash = SHA-256(32 bytes brutos)` (`bytea`, `UNIQUE`), igual a `bearer_hash` de sessão. Hash rápido é correto aqui: o segredo tem 256 bits aleatórios (não há senha a adivinhar; Argon2id é para senha humana). Mais `hint` = últimos 4 hex (identifica na lista, não reconstrói). O valor **nunca** vai a banco, auditoria, outbox, log, erro, `Debug`, URL ou resposta de lista. |
| Na memória | `Zeroizing`; tipo opaco sem `Display`; a resposta de emissão leva `Cache-Control: no-store`. |
| Validade | obrigatória: `expires_in_seconds` de **3 600** a **7 776 000** (90 d), padrão **2 592 000** (30 d) — **PROVISÓRIO** (o teto repete o de grants, `0045_operator_grants.sql`/DEC-118; Pergunta 10). Julgada pelo instante central `clock_timestamp()` ([LICOES](../../desenvolvimento/LICOES-REVISAO.md) 7). |
| Quantidade | até **2 tokens ativos por conta** (sobreposição de rotação) e **50 contas ativas por organização** — **PROVISÓRIO**; contados sob `FOR UPDATE` da conta/organização (corrida provada com transação aberta). |
| Uso | `last_used_at` atualizado no máximo 1×/min por token (sem amplificar escrita). Sem expiração por inatividade (só a validade). |

### Escopo ⊆ papel ⊆ dono

- A conta tem **`role`** ∈ `reader` | `operator` (**imutável**; Administrador não, Pergunta 6) e **`scopes`**: lista de nomes de `Capability` (`asset.read`…), 1 a 40, sem repetição.
- **`scopes` ⊆ `service_eligible` ∩ capacidades de `role_rule(role, …)` (`Allowed` ou `NeedsGrant`).** Lista elegível **PROVISÓRIA** (a fonte é `Capability::service_eligible()`; conferida contra `role_rule`/`catalog!` em 11/11/2026):
  - `reader`: `asset.read`, `site.read`, `agent.read`, `transport_policy.read`, `artifact.read`, `retention.read`, `collection.read`, `schedule.read`, `policy.read`, `alert.read`, `change.read`.
  - `operator`: as anteriores mais `asset.create`, `asset.update`, `alert.acknowledge`, `agent_log.read` e as que dependem de grant do dono: `collection.run`, `change.apply`.
  - **Nunca elegíveis:** `asset.delete/restore/reclassify/list_deleted`, `artifact.read_raw`, `terminal.open`, `discovery.run` (decisão da OND-05), `notification.read`, `problem_report.*` (dados da **pessoa**, que a delegação confundiria com o dono), `automation.manage`, `write_policy.manage`, `change.manage` e todas as de administração (credenciais, membros, grants, retenção, Git, notificações, políticas, agendas, organização, auditoria, contas de serviço).
- **Escopo ⊆ criador:** os escopos que dependem de grant (`collection.run`, `change.apply`) só são aceitos se o **ator** (na criação e na adoção) tem **agora** grant ativo do tipo correspondente (qualquer escopo de ativo); senão `422 scope_exceeds_owner`. Em uso, o grant **do dono** decide por ativo, escopo e validade (`authorization::require` com `Subject` do dono): grant vencido ou do outro ativo ⇒ `403`, mesmo com token válido.
- **Escopo só encolhe:** `PATCH` pode reduzir `scopes` (efeito imediato em todos os tokens, que herdam da conta); ampliar exige **nova conta** (`422 scope_not_narrower`). Impede ampliar silenciosamente o poder de um token já distribuído. A regra tem **duas camadas** (REST e gatilho do banco, com teste de cada uma, [LICOES](../../desenvolvimento/LICOES-REVISAO.md) 14).
- **O dono segue Administrador da organização:** dono suspenso, vínculo revogado ou papel rebaixado ⇒ conta `dormant`: todos os tokens passam a `401`, **sem herança** (outro administrador *adota*; a adoção revoga todos os tokens existentes e exige emitir novos). Um token dormente volta a valer **só** se o *mesmo* dono voltar a ser Administrador ativo (o estado é calculado, não gravado).

### Fechamento por rota (`x-service-access`)

Três valores, declarados **em toda operação** da OpenAPI (a regra de lint nova "operação sem `x-service-access`" falha; hoje 214 operações, 10 novas: ver [T4](06-T4-cli.md), coluna *token*):

- `role` — alcançável por token; o papel da conta, o escopo e o dono decidem como numa sessão (168 das 214 atuais, muitas resultam `403` para `reader`/`operator`: ex.: tudo que é só de administrador).
- `denied` — **fechada a token** (`403 service_token_not_allowed`), seja qual for o papel (46 das 214 atuais): **(a)** todas as operações fora de `/organizations/{organizationId}` (identidade, sessões, usuários, instância, destinos de webhook, auditoria da instalação, modelos, `getChangelog`, `getRoleCatalog`, material de recuperação): 34; **(b)** as de confirmação por TOTP (`confirmChange`, `resolveChange`, `putChangeSettings`, `putWritePolicy`): o token não tem TOTP e P-42 exige humano; **(c)** as de dado **da pessoa** que a delegação confundiria com o dono (`listNotifications`, `getUnreadNotificationCount`, `readAllNotifications`, `readNotification`, `listProblemReports`, `createProblemReport`, `getProblemReport`, `downloadProblemReport`); **(d)** as 9 de contas de serviço e tokens.
- `self` — só token: `getOwnServiceToken` (`GET /api/v1/auth/service-token`); sessão humana recebe `403 service_token_required`.

**Quatro mecanismos, cada um com teste isolado** (mutar um por vez, [LICOES](../../desenvolvimento/LICOES-REVISAO.md) 14/16): (1) **camada `service_gate`** na `router()`: com `tsa_` no cabeçalho, rota não listada como `role`/`self` ⇒ `403` **antes** do handler (a lista é uma constante Rust conferida contra a OpenAPI por `tests/service_access_contract.rs`, que lê `x-service-access` com o leitor de `tests/contract.rs`); (2) `authenticate` devolve `Identity.service = Some(ServiceContext{ account_id, token_id, organization_id, role, scopes })` com `global = false` **forçado** (o atalho do Administrador global, DEC-060, nunca se aplica); (3) `authorization::require`: organização do alvo ≠ a da conta ⇒ `404`; capacidade fora de `scopes` ou de `service_eligible`, ou negada por `role_rule` da **conta** ou do **dono** ⇒ `403`; (4) a função única de reautenticação por TOTP (04-T5) recusa identidade de serviço (defesa das 4 operações de (b)). As operações de (c) só têm o mecanismo (1): é **camada única, declarada**, e o teste por rota cobre. `set_context` fixa `tarantula.service_account_id`/`tarantula.service_token_id` (RLS enxerga o dono, `global=false`); um gatilho `BEFORE INSERT` em `audit_events` copia esses dois valores para `details` — **um ponto**, sem editar os ~50 pontos de auditoria.

### Dados (migração `0500_service_accounts.sql`)

- `service_accounts`: `id` (uuid texto), `organization_id`, `name` (1–120, único por organização sem distinção de caixa entre contas não revogadas), `description` (≤ 500), `role`, `scopes text[]` (CHECK de cardinalidade e de vocabulário), `owner_user_id` (FK composta `(organization_id, owner_user_id)` → `memberships`), `created_by`, `status` (`active` | `revoked`, final), `revision`, instantes. Revogada é terminal (gatilho; nem o dono do schema reabre).
- `service_account_tokens`: `id`, `organization_id`, `service_account_id` (FK composta com a conta), `token_hash bytea UNIQUE`, `hint char(4)`, `label` (≤ 80), `expires_at` **NOT NULL** com `CHECK expires_at <= created_at + interval '7776000 seconds'`, `status` (`active` | `revoked`), `revoked_at/by/cause` (`administrator` | `account_revoked` | `adopted`), `last_used_at`, `created_by`, `created_at`. Gatilho: só `status`/`revoked_*`/`last_used_at` mudam; `revoked` é final; nenhum campo do token muda.
- RLS `FORCE` em ambas; leitura por Administrador ativo da organização e pelo global (DEC-060, auditada); **nenhum `UPDATE`/`DELETE`** para o papel runtime; mutação por rotinas `SECURITY DEFINER` com `search_path` fixo, `REVOKE … FROM PUBLIC` e `PTA20` (contexto de organização): `service_account_create/narrow/revoke/adopt`, `service_token_issue` (conta e contagem sob `FOR UPDATE`; recusa acima de 2 ativos), `service_token_revoke`, **`resolve_service_token(hash)`** (a única porta de leitura por hash, devolve token, conta, organização, dono, papel do dono, escopos, validade e estados; **não** devolve o hash). O dono do schema também é testado ([LICOES](../../desenvolvimento/LICOES-REVISAO.md) 11).
- Gatilho `BEFORE INSERT` em `audit_events` (acima) e `last_used_at` pela rotina `service_token_touch` (≤ 1×/min).

### Capacidades novas (`catalog!` em `authorization.rs`)

`service_account.read`, `service_account.manage` (índice: matriz). Ambas **administrativas** (não são operação em equipamento: sem grant). Fora de `service_eligible`. `GET /roles` passa a listá-las; `tests/roles.rs` e a matriz absorvem. Não adicionam linha à `grant_capability`. **`GET /roles` (DEC-122, catálogo calculado de `role_rule`) ganha em cada permissão o booleano aditivo `service_eligible`**, calculado de `Capability::service_eligible()`: a WEB ([T10](06-T10-web-contas-de-servico.md)), a CLI e a TUI montam a escolha de escopos **a partir dele**, sem duplicar a lista em PHP, Vue ou Rust do cliente (regra canônica só no SERVER).

### Autenticação na API

`authenticate_unrestricted`: se o `Bearer` começa por `tsa_` e tem 68 caracteres válidos ⇒ `service_accounts::authenticate`: calcula o hash, consulta `resolve_service_token`, aplica **na ordem**: forma → limite de taxa → token existente e `active` e `expires_at > clock_timestamp()` → conta `active` → dono ativo (usuário `active`, vínculo `active`, papel `organization_administrator`) → `Identity.service`. Qualquer falha: `401` único. Organização **suspensa** não é `401`: o token segue válido e cada operação responde `403` por `require` (DEC-067/070: suspensão bloqueia, não revoga). Trabalho já aceito não é cancelado (DEC-071), como na sessão. O *gate* de `password_change_required` não se aplica a token (a marca é da sessão).

**Limite de taxa (PROVISÓRIO, em memória do processo; declarado: zerado ao reiniciar, uma instância).** Por token válido: balde de **300 requisições/min** com rajada **60**; excesso ⇒ `429 rate_limited` com `Retry-After` (só o token excedente é afetado). Apresentações **desconhecidas**: balde global de **600/min** que só troca `401` por `429` para quem já é inválido (não pode prejudicar token válido). Tabela de baldes limitada (10 000 entradas, descarte do mais antigo; tamanho fixo contra esgotamento de memória). Emissão: **10 por hora por organização** (`429 issuance_rate_limited`, banco). Rejeições **não** geram uma linha de auditoria cada: agregadas (≤ 1 linha por token e hora, ≤ 1 por minuto para desconhecido) com contador visível (`service_token.rejected`, `rejected_count`), para o atacante não inflar a trilha ([LICOES](../../desenvolvimento/LICOES-REVISAO.md) 6).

### API (sob `/api/v1/organizations/{o}/` salvo `getOwnServiceToken`)

Convenções do [CONTRATO-OND-03](../CONTRATO-OND-03.md)/[OND-04](../CONTRATO-OND-04.md) (401 → 404 → 403 → 400; RFC 9457; cursor opaco padrão 50, máximo 100; `ETag` com a revisão entre aspas; `Idempotency-Key` em toda mutação; lint 0). Nenhuma resposta traz o valor do token exceto a de emissão.

| Operação | Rota | Resumo |
|---|---|---|
| `listServiceAccounts` | `GET /service-accounts` | cursor; filtro `state` (`active`/`dormant`/`revoked`) e `q` literal no nome. Cada item: `id`, `name`, `description`, `role`, `scopes`, `state`, `owner` (`id`, `username`), `active_tokens`, `revision`. |
| `createServiceAccount` | `POST /service-accounts` | `{name, description?, role, scopes}`; `201` com `ETag`; `409 service_account_name_exists`, `409 service_account_limit_reached` (com `limit`); `422 scope_exceeds_role` / `scope_exceeds_owner`; `403 membership_required` se o ator (global sem vínculo) não tem vínculo de Administrador. Sem token: a emissão é um segundo passo. |
| `getServiceAccount` | `GET /service-accounts/{serviceAccountId}` | outra organização ⇒ `404`. |
| `updateServiceAccount` | `PATCH …/{id}` | `If-Match`; `name`, `description`, `scopes` (só encolhe: `422 scope_not_narrower`). |
| `revokeServiceAccount` | `DELETE …/{id}` | `200` com a conta `revoked`; revoga todos os tokens **na mesma transação**; repetir é idempotente por natureza (sem nova auditoria). |
| `adoptServiceAccount` | `POST …/{id}/adopt` | `If-Match`, `{totp_code}`; o ator (Administrador com vínculo) vira dono; **revoga todos os tokens**; reavalia `scopes` contra os grants do novo dono (`422 scope_exceeds_owner`). Exige a trava `reauth_throttles` (`429 reauthentication_locked`, controle positivo: código certo depois do bloqueio é aceito). |
| `listServiceAccountTokens` | `GET …/{id}/tokens` | metadados: `id`, `hint`, `label`, `state` (`active`/`expired`/`revoked`), `created_at`, `expires_at`, `last_used_at`, `revoked_at`. Nunca o valor. |
| `issueServiceAccountToken` | `POST …/{id}/tokens` | `{label?, expires_in_seconds?, totp_code}`; `201` com **`token` uma vez** e `Cache-Control: no-store`; replay da mesma chave e corpo ⇒ `200` com `token: null`; `409 token_limit_reached` (com `limit`), `409 service_account_revoked`/`service_account_dormant`, `429 issuance_rate_limited`, `429 reauthentication_locked`. |
| `revokeServiceAccountToken` | `DELETE …/{id}/tokens/{tokenId}` | efeito já no próximo pedido (`401`); idempotente por natureza; token de outra conta ou organização ⇒ `404`. |
| `getOwnServiceToken` | `GET /api/v1/auth/service-token` | só token: `{service_account_id, name, organization_id, role, scopes, token_id, hint, expires_at, owner_state}`; usado por `tarantula whoami` e `doctor`. |

O `confirmar` de uma operação por token **nunca** existe (índice, Pergunta 8). `If-Match` ausente ⇒ `428`; revisão antiga ⇒ `412`.

### Matriz (T-04)

Linha de cada uma das 10 rotas em `tests/authorization_matrix.rs`: 4 papéis (Administrador global **sem** vínculo e **com** vínculo, Administrador da organização, Operador, Leitor) × própria organização, outra organização, suspensa, vínculo revogado, sem sessão, sessão revogada, **e uma coluna nova "token de serviço"** (`403 service_token_not_allowed`; `getOwnServiceToken` ⇒ aceito). Mais a **matriz de token sobre as rotas existentes**, gerada da OpenAPI: para cada operação, com token de `reader` e de `operator` e escopos coerentes, o resultado esperado conforme `x-service-access` (`denied` ⇒ `403` e, se a rota é por organização, o mesmo com o token da organização B ⇒ `404`/`403` conforme a regra), com **controle positivo**: a mesma rota com sessão humana autorizada responde conforme o contrato.

### Auditoria

Ações: `service_account.created`, `.narrowed` (inclui renomear), `.revoked`, `.adopted`, `.listed`/`.read` (Administrador global sem vínculo, DEC-105), `service_token.issued`, `.revoked`, `.rejected` (agregada). Todas com o **ator humano dono ou emissor**; toda ação feita **por token** carrega `service_account_id` e `token_id` em `details` (gatilho acima). Chaves novas na lista fechada de `audit_read.rs` (DEC-121; ordem alfabética, uma por linha): `rejected_count`, `service_account_id`, `scope_count`, `token_id` (e `role`, se ainda não existir). **O valor do token e seus bytes nunca.** O `Idempotency-Key` fica sob `actor_user_id` (o dono) em `organization_idempotency`: token e sessão do mesmo dono compartilham o espaço de chaves; a chave do cliente é aleatória de 128 bits, colisão desprezível, risco registrado.

### Invariantes de segurança

1. Valor do token só na resposta da emissão; hash em repouso; varredura ponta a ponta de **todas** as tabelas, saídas e arquivos com o token plantado **acha** o token em um controle positivo e **não** o acha no uso normal ([LICOES](../../desenvolvimento/LICOES-REVISAO.md) 9).
2. Token de B nunca lê/escreve em A: toda rota por organização e todo `{serviceAccountId}`/`{tokenId}` de outra organização ou conta ⇒ `404` (IDOR); `global` jamais verdadeiro com token.
3. Poder efetivo = interseção; nunca união. Mudar o papel, os grants ou o vínculo do dono reduz o token **na próxima requisição**, sem esperar expirar.
4. Operação em equipamento exige o **grant do dono**, por ativo, com escopo e validade; token não concede grant nem o contorna; grant vencido ⇒ `403` (e o controle positivo dentro da validade ⇒ `202`).
5. Expiração, revogação e contagem pelo instante central; corrida de emissão (3.ª emissão simultânea) provada com **transação aberta** segurando a conta, não com repetição.
6. Estados em duas camadas (condição no `UPDATE` **e** gatilho), com teste de cada transição proibida, inclusive por SQL direto e pelo dono do schema ([OND-04, regra 5](../CONTRATO-OND-04.md)).
7. A resposta de emissão nunca é guardada para reexibição (o armazenamento de idempotência guarda só metadados: `token: null` no replay).
8. Falha do limitador de taxa nunca abre a porta: sem estado, aplica o balde mais restritivo.

### Relação com a automação de correção (04-T7)

Independentes. A autorização de automação continua **ato do Administrador da organização**, com `authorized_by` humano e prazo ≤ teto do tipo (DEC-130 #2); `automation.manage` **não é elegível** a token. Uma conta de serviço pode *criar uma mudança* (`change.apply` por grant do dono), mas não confirmá-la nem criar automação.

### Provas exigidas (`tests/service_accounts.rs`, `TARANTULA_TEST_REQUIRE_DB=1`)

Cada recusa com **controle positivo** no mesmo cenário.

1. **Token só uma vez / hash em repouso:** emissão devolve o valor; replay devolve `null`; listas, auditoria, outbox e respostas não o contêm; `token_hash` = SHA-256 dos bytes; plantar o valor e varrer acha (controle).
2. **Escopo ⊆ papel ⊆ dono:** conta `reader` com escopo de operador, escopo inexistente, inelegível (`asset.delete`, `notification.read`), de grant sem grant do ator, ampliação via `PATCH` ⇒ recusas; o mesmo com escopo válido ⇒ aceito. Dono rebaixado/suspenso/vínculo revogado ⇒ `401` imediato; voltou a ser Administrador ⇒ volta a valer.
3. **Expiração e revogação:** validade fora de 3 600–7 776 000 ⇒ `400`; token vencido ⇒ `401` no limite exato (instante central, relógio adiantado e atrasado do chamador irrelevantes); revogar token/conta ⇒ próximo pedido `401`; adoção revoga todos.
4. **IDOR:** token de A em toda rota por organização de B ⇒ `404` (gerada da OpenAPI); `{serviceAccountId}`/`{tokenId}` alheios ⇒ `404`; `global` falso.
5. **Rotas fechadas:** toda operação `denied` ⇒ `403 service_token_not_allowed` com token válido (inclui `PATCH /auth/me`, `POST /auth/password`, `listNotifications`, `confirmChange`, `/users`); `self` só para token.
6. **Equipamento exige grant:** `createCollection` com token `operator` sem grant do dono ⇒ `403`; com grant ⇒ `202`; grant vencido/de outro ativo ⇒ `403`; token não consegue `confirmChange` nem `terminal`.
7. **Limites e taxa:** 3.º token ativo ⇒ `409` (corrida com transação aberta); 51.ª conta ⇒ `409`; 301.ª requisição/min do token ⇒ `429` + `Retry-After` e **outro token inalterado**; apresentações inválidas em massa não afetam token válido; excesso de emissões ⇒ `429`.
8. **Auditoria:** ator = dono, `service_account_id` e `token_id` presentes, valor ausente; agregação de rejeições com contador; organização suspensa ⇒ `403` (não `401`) e nada cancelado.
9. **Banco:** como runtime **e como dono do schema**: `UPDATE`/`DELETE` direto recusados; alterar `token_hash`/`expires_at`/`scopes` ampliando ⇒ gatilho; `resolve_service_token` não devolve hash; migração: `migrations_checksums` e `migrate` duas vezes.

**Mutações provadas (até 8; quebrar, rodar `service_accounts`, `service_access_contract` e `authorization_matrix`, restaurar, conferir por hash):** (M1) aceitar escopo fora do papel; (M2) ignorar dono inativo; (M3) tirar o *pin* de organização em `require`; (M4) devolver o token no replay (ou guardar em claro); (M5) aceitar token vencido; (M6) aceitar token revogado; (M7) desligar `service_gate`; (M8) desligar o limitador. Sobrevivente vira teste ou redundância justificada (ex.: REST × gatilho em "só encolhe").

### Alternativas não escolhidas

- **Conta como linha de `users`** (`kind = service`, vínculo e grants próprios): reusa grants/RLS, mas toca login, listas e o fluxo de grants (o concedente teria de segurar o que concede), abre risco de conta sem humano responsável e muda código de cinco módulos. Mantida como alternativa se o responsável quiser contas **independentes** de pessoa (Pergunta 2).
- **JWT/OAuth2 client credentials ou mTLS:** sem IdP (ARQUITETURA), revogação imediata e hash em repouso ficariam piores; mTLS é da PKI dos AGENTs.
- **Token herdando a sessão (cookie/refresh):** não é automação.

### Riscos e dívidas previstas

- **Delegação confunde "dono" e "token" em dados da pessoa** (notificações, relatórios de problema, chaves de idempotência): mitigado por fechar as rotas de dado da pessoa e documentar o espaço de chaves; dado novo "do próprio usuário" precisa declarar `x-service-access`.
- **Rebaixar o dono derruba os tokens** (mais severo que o necessário): fail closed; adoção resolve. Limitador de taxa em memória: não cobre instâncias múltiplas (HA não prometida).
- Sem escopo por site/tag no token (Pergunta 7); o alcance sobre ativos é o do grant do dono: um dono com grant amplo empresta amplitude a um token de coleta. Registrado; mitigar pedindo ao Administrador um grant estreito a um dono dedicado.
- Dependência nova nesta tarefa: **nenhuma** (`ring`, `sqlx`, `axum` já presentes).

## Implementação (06-T2): o que entrou, provado, não provado, dívidas

Estado: **SERVER implementado e testado; revisão do Sênior (obrigatória: autenticação, RLS, isolamento, segredo) ainda não feita.** Tela WEB (T10), `api-client` (T3) e CLI (T4) são de outras trilhas e **não** foram tocados. Sem dependência nova. Fonte de cada número abaixo: o comando citado, em 11/11/2026.

### O que entrou

| Arquivo | Conteúdo |
|---|---|
| `migrations/0500_service_accounts.sql` | tabelas `service_accounts` e `service_account_tokens` (RLS `FORCE`, só `SELECT` ao runtime, escrita só por rotinas `SECURITY DEFINER` com `search_path` fixo, `REVOKE … FROM PUBLIC` e `PTA20`), gatilhos que valem também para o dono do schema (só encolhe, revogado é final, nada muda além de estado e `last_used_at`, sem `DELETE`/`TRUNCATE`), CHECK de vocabulário e de janela (1 h a 90 d), `resolve_service_token(hash)` (a única leitura por hash; não devolve o hash), `service_token_issue` (conta sob `FOR UPDATE`, máx. 2 ativos, 10 emissões/h por organização sob trava consultiva), gatilho em `audit_events` que copia `service_account_id`/`token_id` para `details` num ponto só (pelo `session_token_hash` do contexto, sem editar os ~50 pontos de auditoria), auditoria agregada `service_token.rejected` (política de `INSERT` só do dono do schema) |
| `src/service_accounts.rs` | `ServiceContext`, `NewToken` (opaco, `Zeroizing`, `Debug` redigido), `resolve`/`authenticate`, `ServiceLimiter` (balde por token, balde global dos inválidos, agregação das rejeições, relógio injetável), `service_gate` (camada da `router()`) |
| `src/service_routes.rs` | tabela `ROUTES`: TODAS as operações do OpenAPI com `Role(capacidade)` / `Denied` / `SelfOnly`; falha fechada para o que não está nela |
| `src/service_accounts_api.rs` | as 9 operações de contas e tokens + `getOwnServiceToken`; cursor, `ETag`/`If-Match`, `Idempotency-Key`, Problem Details; repetição da emissão devolve `200` com `token: null` e o registro de idempotência só guarda metadados |
| `src/authorization.rs` | `ServiceAccountRead`/`ServiceAccountManage` dentro de `catalog!`, `Capability::service_eligible()`/`from_name`, `Subject.service`, pino de organização e de escopos em `require` |
| `src/auth.rs`, `changes_api.rs` | `Identity.service`, `authenticate_unrestricted` e `bearer_hash` aceitam `tsa_`; `ensure_can_manage_members` e `reauthenticate` recusam identidade de serviço |
| `src/roles.rs`, `src/audit_read.rs`, `src/http.rs`, `src/lib.rs` | `service_eligible` em `GET /roles`; chaves `rejected_count`, `scope_count`, `service_account_id`, `token_id`; limitador no `AppState`; camada e rotas |
| `protocol/admin.openapi.yaml`, `tools/openapi_lint.py` | 10 operações novas, `x-service-access` em **todas** (224), regra **SVC-01** com autoteste; `Permission.service_eligible` |
| `tests/service_accounts.rs`, `tests/service_access_contract.rs`, `tests/authorization_matrix.rs`, `tests/fixtures/migrations.sha256` | suítes novas, 4 linhas de rota na matriz T-04 e a linha da migração; `service: None` nas 8 construções de `Subject` de 6 suítes existentes |

`main.rs` **não** foi editado: o limitador sobe em `AppState::new`/`with_totp_key`.

### Decisões de desenho tomadas na implementação (o Gerente confirma ou corrige)

1. **A tabela do gate leva a capacidade de cada rota** (não só "listada"): o gate para um token cujos escopos não têm a capacidade da rota (`403 service_scope_denied`) **antes** do handler. Motivo: 8 handlers antigos decidem por `ensure_can_manage_members`/`identity.global` e não por `require`; com o dono Administrador eles autorizariam um token de leitor. O gate é a primeira camada e `require` (pino + escopos) a segunda; `ensure_can_manage_members` e `reauthenticate` recusam identidade de serviço como terceira. A classificação continua a do contrato: 168 `role`, 55 `denied` (46 + as 9 de contas), 1 `self`.
2. **Só o DONO emite token** (`403 service_account_owner_required` para outro administrador): um token atua como o dono, então outro administrador emitiria com os grants que não tem, o que contradiz "um token nunca tem mais poder que quem o criou". Quem quer a conta de outro a **adota** (revoga tudo e emite os seus). O contrato dizia "o ator", ambíguo.
3. **`cancelChange` e `cancelCollection`/`resolveUncertainJob` ficam fechados a token** (a capacidade da linha é `change.manage`/`policy.manage`, não elegível): o contrato só abre "prévia e solicitação" e a coleta; cancelar mudança é ato de pessoa. Reabrir é uma linha.
4. **`runtime_session_context_matches()` (0023) é a segunda trava no banco e só aceita sessão viva**: sem ajuste, um token não lia o catálogo de modelos (a coleta devolvia `model_not_found`) nem os AGENTs. A 0500 acrescenta `service_token_context_matches()` (token ativo, não vencido, conta ativa, o ator do contexto é o dono, ainda Administrador ativo, nunca global, organização do contexto = a do token) e `runtime_live_context_matches()` (sessão **ou** token), e troca **só** as 3 políticas de leitura de modelos (`DROP`/`CREATE POLICY`) e `agent_admin_access` (`CREATE OR REPLACE`, mesmo corpo, uma chamada trocada; ninguém mais o substituiu: conferido em `migrations/`). Sessões, perfil, senha, instância, recuperação e notificações da instalação continuam só com sessão: um token não os alcança nem por esquecimento de um handler.
5. **Rejeição agregada**: a primeira rejeição de um token conhecido grava a linha na hora (contador 1); as seguintes só acumulam e a linha seguinte sai depois de 1 h, com `rejected_count` = todas desde a anterior (≤ 1 linha por token e hora). Desconhecidos: ≤ 1 por minuto, sem organização, sem o valor. O contador visível "atrasa" até a próxima linha.
6. **Autenticação é resolvida duas vezes por pedido de token** (gate e handler) e só o gate cobra o limitador; o custo é uma consulta a mais por pedido (dívida abaixo).
7. **`PATCH` de conta aceita subconjunto igual** (no-op de escopos) e `DELETE` de conta exige `If-Match` mas, já revogada, responde `200` sem checar a revisão (idempotente).
8. `getOrganization` não tem capacidade (`Role(None)`): o pino de organização decide; um token lê a própria organização.

### Provado (executado)

- `python -X utf8 tools/verificar.py run --suites service_accounts,service_access_contract,authorization_matrix,roles,contract,migrations_checksums,authorization,rls,audit_read,operator_grants` (banco descartável em loopback, `TARANTULA_TEST_REQUIRE_DB=1` injetado pelo script): `VERDE | passou 98, falhou 0, ignorado 0`, fmt e clippy(server) ok. As suítes novas sozinhas: `service_accounts` 21 testes, `service_access_contract` 4. Outras suítes que o código compartilhado toca, em lotes: `operations_require_grant, sites, transport_policy, artifacts, sessions_api, api_identity, users_profile` (104 passaram), `collections_api, agent_enrollment, agent_logs_api, instance_settings, password_check, write_authorizations, changes, assets_api, administration_without_web, notifications_inapp` (124), `account_*, membership_lookup, agent_lifecycle, alerts_api, credential_profiles, policies, retention, host_keys` (146), `authorization_matrix, roles, contract, migrations_checksums, authorization, rls, runtime_guard, models, audit_read, agent_admin` (88); `cargo test --lib`: 254. `openapi_lint.py`: 0 violações (224 operações, 21 regras) e `--autoteste` OK.
- **Token uma vez / hash em repouso:** emissão `201` com `Cache-Control: no-store`; repetição `200` com `token: null` e uma só linha; mesma chave com outro corpo `409`; `token_hash` = SHA-256 dos bytes; varredura de **todas** as tabelas do schema e das respostas (listas, leitura, auditoria da API, `whoami`) não acha o valor, e a mesma varredura **acha** o valor plantado numa tabela e o hash em `service_account_tokens` (controle positivo).
- **Escopo ⊆ papel ⊆ dono:** leitor com escopo de operador, inexistente, repetido, 41, vazio, inelegível (`asset.delete`, `notification.read`, `terminal.open`, `service_account.manage`), de grant sem grant do dono, papel `administrator`: recusados, cada um com o irmão aceito; ampliar por `PATCH` `422 scope_not_narrower`; o gatilho do banco recusa ampliar também ao dono do schema e aceita encolher.
- **Dono dormente:** rebaixado, suspenso e vínculo revogado ⇒ `401` imediato, e volta a valer quando o mesmo dono volta; a lista mostra `dormant`; o `401` é o mesmo de um token inventado (sem oráculo).
- **Validade e revogação:** `expires_in_seconds` fora de 3 600–7 776 000 ⇒ `400`, nos limites aceito, padrão 30 d; token com fim a 2 s: válido, depois `401` pelo relógio do banco, com o relógio do chamador em 2100 e em 1970 sem efeito; revogar um token não afeta o outro; revogar conta revoga os tokens; adoção revoga **todos**, exige TOTP e vínculo, e o antigo dono não emite mais; repetir revogação não grava evento.
- **TOTP:** código errado/malformado/ausente, trava após 5 (`429` + `Retry-After`) e o código certo aceito de novo quando a trava acaba; código de um uso.
- **IDOR:** token de A em **todas** as operações `/organizations/{o}/…` (gerado do OpenAPI) com a organização B ⇒ `404`, igual a organização inexistente; ids de conta/token de outra organização ⇒ `404`.
- **Rotas fechadas:** gerado do OpenAPI, as 55 `denied` ⇒ `403 service_token_not_allowed` com token `operator` e `reader`; as 168 `role` seguem uma lista de alcançáveis escrita à mão (independente da tabela): fora dela `403 service_scope_denied`, dentro dela nunca os dois `403` do gate, e o leitor perde as de operador; `PATCH /auth/me`, `POST /auth/password`, `/users`, `confirmChange`, criar/emitir/revogar conta com token ⇒ `403`; `getOwnServiceToken` só para token (sessão `403 service_token_required`).
- **Equipamento exige o grant do dono:** `createCollection` com token de escopo `collection.run` ⇒ `202` com o grant do dono, `403` depois que o grant é revogado (e o dono, como pessoa, também `403`); `require` direto: pino de organização (`404`), escopos, papel da conta, grant em vigor/vencido/sem grant.
- **Limites e taxa:** 3.º token `409` (e a corrida com **transação aberta** segurando a conta: a 2.ª emissão espera e vê 2 ativos), 51.ª conta `409`, 11.ª emissão `429 issuance_rate_limited`, 61.º pedido do token `429` com `Retry-After`, **outro token intacto**, o primeiro volta com o relógio avançado, apresentações inválidas em massa `401`→`429` sem afetar o token válido.
- **Auditoria:** o que o token faz grava o **dono** como ator e `service_account_id`/`token_id` em `details` (e o mesmo ato da pessoa não leva as chaves); a API de auditoria mostra as duas chaves e nunca o valor; 30 recusas ⇒ 1 linha com `rejected_count` 1, e 1 h depois a seguinte com 30; organização suspensa ⇒ `403`, não `401`, e o token volta quando ela volta.
- **Banco:** como runtime (`UPDATE`/`DELETE`/`INSERT` recusados) e como dono do schema (hash, validade, dica, papel, ampliar escopo, reabrir revogado, `TRUNCATE`: recusados; `DELETE`: nenhuma linha, nada apagado); CHECK de vocabulário (leitor com escopo de operador) e de janela (> 90 d); `resolve_service_token` não tem coluna de hash; rotinas recusam contexto de outra organização (`PTA20`) e quem não administra (`42501`), com o controle positivo.
- **Contrato:** `tests/service_access_contract.rs` compara, nos dois sentidos, `x-service-access` de cada operação do OpenAPI com `ROUTES`; o vocabulário de escopos da migração com `service_eligible()` (e o do leitor com o que `role_rule` permite); o que tem de ficar fechado. `python -X utf8 tools/openapi_lint.py` em 0 violações (224 operações, 21 regras; `--autoteste` OK).
- **Leitura real por token:** 19 rotas de leitura (ativos, sites, AGENTs, alertas, coletas, agendas, políticas, mudanças…) respondem `200` a um token, como à pessoa dona.

### Mutações (8, só predicados de segurança): todas mortas

Cada uma foi aplicada sozinha, rodadas `service_accounts` + `service_access_contract`, o arquivo restaurado e conferido por SHA-256 (idêntico ao de antes). Resultado de 11/11/2026:

| # | Mutação | Morta por |
|---|---|---|
| M1 | `ServiceContext::allows` deixa de consultar `role_rule` da CONTA (escopo ⊆ papel no uso) | `require_pins_the_organization_and_the_scopes_of_a_token_by_itself` |
| M2 | `resolve` ignora `owner_active` (dono dormente vale) | `an_owner_that_stops_administering_makes_every_token_answer_401_and_returns_when_they_do` |
| M3 | `authorization::require` perde o pino de organização | `require_pins_…` (com o dono Administrador também da outra organização: sem o pino ele entraria) e a geração a partir do OpenAPI |
| M4 | o registro de idempotência da emissão guarda o valor | varredura de todas as tabelas, em `a_token_is_shown_once_…` e `what_a_token_did_carries_…` |
| M5 | token vencido vale | `validity_is_bounded_and_judged_by_the_clock_of_the_database` |
| M6 | token revogado vale | `revoking_a_token_the_account_or_adopting_it_stops_the_next_request` |
| M7 | `service_gate` desligado | 4 testes: rotas fechadas, IDOR (`getOrganizationPasswordCheck` só o gate protege: handler antigo), taxa e rejeições |
| M8 | limitador de taxa desligado | `the_rate_is_per_token_…` e `rejections_are_aggregated_…` |

**Sobreviventes declarados (não mutados, fora das 8):** a checagem REST de "escopo ⊆ papel" na criação (`parse_scopes`) tem o CHECK `service_scopes_valid` do banco atrás, com a mesma resposta (`422 scope_exceeds_role`): redundância deliberada (camadas REST e banco; o gatilho "só encolhe" também). `service_scopes_within_owner` (escopo de grant ⊆ grants do criador, no banco) é provada pelo `422 scope_exceeds_owner` com irmão aceito, mas não foi mutada.

### Não provado, dívidas e limites declarados

- **Revisão do Sênior pendente** (autenticação, RLS, isolamento, segredo). Nada aqui foi homologado em plataforma da matriz (E1: banco descartável em loopback, Windows).
- **`verificar.py run --afetados` completo NÃO foi concluído:** a migração e `auth.rs`/`http.rs` mapeiam para as 84 suítes do servidor mais os e2e do AGENT; essa execução em uma só rodada esgotou as conexões do PostgreSQL compartilhado (`PoolTimedOut`, `AddrInUse`, banco-modelo apagado por outra trilha) e deu 526 falhas **todas** de ambiente (0 não ambientais, conferido em `ultimo.json`). As suítes foram então rodadas em lotes de até 10 (acima). Suítes fora desses lotes (por exemplo `git_export`, `schedules_*`, `evaluation_*`, `notifications`, `dispatch`, `jobs`, `outbox`) **não** foram reexecutadas depois da mudança; a mudança nelas é só o `Identity.service` e o `service: None` de `Subject`.
- **Fumaça de conexões:** a suíte `service_accounts` limita a 3 cenários simultâneos (cada um abre dois pools); sem isso o servidor de teste responde `503` a pedidos corretos por falta de conexão.
- **Limitador em memória** (uma instância; zera ao reiniciar). Valores **provisórios** (Pergunta 10): 300/min por token com rajada 60, 600/min para inválidos, 2 tokens, 50 contas, 10 emissões/h, 30 d padrão e 90 d máximo.
- **Duas resoluções por pedido** (gate e handler): se o custo importar, o gate pode deixar o `ServiceContext` em `request.extensions()` e `authenticate_unrestricted` passar a ler de lá. Não medido.
- **Comparação em tempo constante:** o token é achado por igualdade do SHA-256 (índice único do banco), não por comparação byte a byte do segredo; com 256 bits aleatórios a medida por tempo não ajuda o atacante (ele não controla o hash). Sem `subtle`.
- **Chave de idempotência** compartilha o espaço do dono (sessão e token do mesmo dono): chave do cliente aleatória de 128 bits, colisão desprezível; registrado.
- **Rotas ainda sem tela/CLI:** T10/T3/T4. `GET /roles` já traz `service_eligible` para elas.
- **Sem purga** de tokens/contas (Pergunta 12); as linhas são âncora de auditoria e `DELETE`/`TRUNCATE` são recusados.
- **Corrida do relógio de TOTP nas suítes:** a suíte rebobina `last_totp_step` (fixture) a cada emissão para poder emitir várias vezes em poucos segundos; a trava e o uso único do código são provados à parte, sem rebobinar.
- **`migrate` duas vezes / upgrade fora de ordem** não foram rodados à parte: o banco-modelo do `verificar.py` aplica as 93 migrações num banco limpo (inclui a 0500) e `migrations_checksums` cobre o manifesto.
