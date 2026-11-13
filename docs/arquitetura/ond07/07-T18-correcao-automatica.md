> Parte do roteiro da OND-07 ([roadmap 3.7](../../superpowers/plans/2026-10-22-roadmap-produto-completo.md)). Um arquivo por tarefa. Trilha `AUTO`, slot de build `e3b`, migrações `0560`–`0561`. Resolve a pergunta P-47 deixada por [04-T2](../ond04/04-T2-politicas.md) (item 11), [04-T5](../ond04/04-T5-mudancas.md) e [04-T7](../ond04/04-T7-autorizacoes-escrita.md) ("a automação não foi feita"). **Contrato escrito antes do código (13/11/2026); ver "Implementação e prova" ao fim.**

## Correção automática (07-T18)

Decisões que valem aqui, sem reabrir nenhuma: **DEC-019** (a v1 inclui correção automática por regras e permissões previamente definidas, sem confirmação por execução), **DEC-020/035/036** (escrita offline bloqueada por padrão; validade explícita dentro do teto da organização por tipo de ação; tempo não comprovado adia, nunca renova), **DEC-071** (trabalho aceito conserva autorização e validade originais), **DEC-074** (operador não configura política nem automação), **DEC-126 #4** (operação em equipamento exige grant; a exceção da automação é só a do item abaixo), **DEC-129** P-40/P-41/P-42/P-47, **DEC-130 #1/#2/#3** (offline só executa o que o SERVER criou e autorizou; **criar ou renovar a autorização de correção automática é ato do Administrador da organização, sem grant `change.apply` de outro administrador**; tetos). Não autoriza alterar equipamento real: toda prova é contra simulador ou *double* do AGENT, e em produção nenhuma ação é gravável enquanto nenhum modelo declarar `error_patterns` (07-T16).

### O que P-47 passa a ser (resposta aos pontos abertos)

A correção automática acontece **somente quando todas** as condições valem, relidas **sob trava** no instante do aceite (nenhuma é cache):

1. a organização está **ativa** e tem a automação **ligada** (`automation_settings.enabled`, padrão `false`; ligar exige TOTP e é auditado);
2. a política está `active`, na revisão corrente **e** com `mode = fix_automatically` lido do **documento** (a coluna `mode` é só cache, [04-T2](../ond04/04-T2-politicas.md) "Decisões e dívidas");
3. a regra tem `auto: true` e `remediation` (opt-in por regra), e a ação da correção é **exatamente** a que a autorização nomeia (uma política que troque a ação deixa de ser coberta);
4. existe uma **autorização de automação** vigente (revisão mais recente, `active`, `valid_until` no futuro) que cobre **regra + ativo**;
5. o **autorizador** segue sendo Administrador da organização: usuário ativo, vínculo ativo, papel `organization_administrator`. Caído, a automação **não dispara** (`owner_inactive` visível na listagem, `automation.skipped` auditado), sem herança: outro administrador precisa renovar. Depois do aceite vale a janela aceita (DEC-071);
6. o **estado esperado** é o avaliado: a versão de configuração do resultado `violation` é a corrente do ativo; senão não se aplica (a reavaliação, que o consumidor de 04-T3 faz sozinho, produz novo resultado) e a coleta de *snapshot* do aceite reconfere a base (`precondition_changed`, existente);
7. as **travas** de [04-T5](../ond04/04-T5-mudancas.md) valem sem exceção: uma mudança aberta por ativo, o **mesmo guard de ciclo** (a 4.ª não manual de (ativo, política, regra) em 24 h não nasce e bloqueia a regra no ativo; só `automation.manage` libera), pré-condições e transporte do modelo, ação gravável pelo modelo assinado, AGENT único que serve o ativo, a mesma `WriteAuthorization` assinada (07-T16), o mesmo registro e auditoria.

**Janela de mudança (P-41) só sinaliza:** o registro e a auditoria da execução trazem `outside_window` (`null` quando nenhuma janela cobre o ativo ou a zona não está disponível); nunca bloqueia.

Sem autorização, vencida, revogada, organização suspensa, automação desligada, autorizador caído, ciclo estourado ou estado divergente ⇒ **não aplica e sinaliza**: ou a execução simplesmente não nasce (sem candidato) ou fica o registro `automation_runs` (`skipped` + código), a auditoria `automation.skipped` e o evento de *outbox* homônimo (consumidor de alertas é de 04-T8). O que **não** é registrado como "pulado" é transitório (ativo ocupado, corrida): tenta de novo no próximo passe.

### A autorização de automação (modelo)

`automation_authorizations` (identidade) e `automation_authorization_revisions` (**imutável**, no molde de `schedule_revisions`: a revisão é exatamente a próxima, `removed` é lápide final, nem o dono reescreve; `TRUNCATE` recusado):

| Campo da revisão | Regra |
|---|---|
| `policy_id`, `rule_id`, `action` | a regra existe na revisão corrente, `auto: true`, política `fix_automatically`; `action` = `remediation.action` **no momento do ato** (a API lê o documento; o motor reconfere a cada disparo) |
| escopo | `organization` \| `site` \| `tag` \| `asset` (o vocabulário dos grants); ativo, site e política de **outra organização** ⇒ `404`; escopo é sempre mais um filtro sobre o escopo da própria política |
| `allow_offline` | só `true` se a organização ligou a escrita offline e o teto `remediation` é > 0; o `offline_ok` emitido ainda exige o mesmo **na hora do disparo** (degrada para online, nunca amplia) |
| `authorized_by`, `authorized_at`, `valid_until` | o ato do Administrador da organização **agora** (`authorized_by` = quem muta, no banco); validade **obrigatória**, no futuro e ≤ **teto da organização para `remediation`** (padrão 24 h, máximo 7 dias; teto `0` = só online e então 24 h): resolve a Pergunta 17 como o contrato já a adotava (**nenhum teto novo**; reinício e retransmissão não renovam; sem grant, renovar a cada ≤ 24 h) |
| `state` | `active` \| `removed`; **renovar ou alterar** é a revisão seguinte (nova validade, novo ato); **revogar** é a lápide |

**Quem pode:** criar, renovar, alterar, revogar e listar é `automation.manage` (Administrador da organização; **sem grant** de ninguém, DEC-130 #2). Operador e leitor `403`; o Administrador **global** segue `403` (a matriz diz `G`; falha fechada até a Pergunta 19, decisão já registrada em 04-T5). Ligar/desligar a automação da organização é `write_policy.manage`. Token de serviço nunca (`x-service-access: denied`).

**Revogar (e desligar a automação da organização) cancela o que ainda não foi entregue:** o mesmo ato cancela, pelo `changes::cancel` existente (mesmas regras de prova de "nada foi escrito"), as mudanças `automatic` dessa autorização (da organização, ao desligar) em `requested`/`authorized`/`prepared`; o que já foi entregue ao AGENT só é limitado pela validade (não há canal de retomada; DEC-020), exatamente como em `write-policy`.

### O motor (`automation::tick`)

Um passe do SERVER lista, por ordem de chave, os **candidatos** (`automation_candidates`, rotina de sistema, recusa sessão de pessoa): resultados `violation` com a versão avaliada = corrente, política corrente e `fix_automatically` pelo cache, organização ativa e ligada, autorização vigente que cobre regra e ativo, autorizador ativo, ativo sem mudança aberta, **sem execução registrada para este episódio** (a chave do episódio é `(ativo, política, regra, since)` mais a revisão da autorização: **uma tentativa por episódio de violação e por revisão**; renovar a autorização reabre os episódios que ficaram `skipped`). Cada candidato é decidido em **transação própria**, sob a trava consultiva da autorização e do ativo, relendo tudo (o resultado ainda é o mesmo, o documento da política, as 7 condições acima) e então, **pelo fluxo existente**: `changes::request_system(origin=automatic)` (guard de ciclo, trava por ativo, modelo e pré-condições) → `changes::confirm_automatic` (o aceite do SISTEMA: `authorization_kind = automation`, coleta de *snapshot* em nome do autorizador como a verificação já faz, janela `min(janela online/offline, valid_until da autorização)`) → `write_authorizations::issue` (mesma assinatura, mesmo pacote, mesmo registro; `authorized_by` assinado é o **id da autorização de automação**, como 04-T7 define). O `changes::advance` existente leva a mudança adiante (snapshot, `prepared`, entrega, verificação). Tentativa que falha por motivo permanente grava `skipped` e desfaz o resto (ponto de salvamento); motivo transitório não grava nada.

### O que o banco garante (migração 0560)

`changes_guard` (refeito da **última** definição, a da 0230, única; [LIÇÕES](../../desenvolvimento/LICOES-REVISAO.md) 12a) passa a aceitar `requested → authorized` por **sistema** apenas com `authorization_kind = automation`, origem `automatic`, `totp_used = false`, **um passo** e `automation_authorization_check(...)` verdadeiro (a autorização cobre a mudança agora, é a revisão mais recente, `authorized_by` e janela dentro da validade, `offline_ok` só com `allow_offline`, organização ativa e ligada, autorizador ativo). A condição vale também para o dono do esquema. `write_authorization_issue` (refeita da última, a da 0251) aceita o sistema só para mudança `automation`. Políticas de auditoria de sistema para `automation.applied|skipped`, `change.confirmed` e `write_authorization.issued` sem ator. RLS `FORCE`, rotinas `SECURITY DEFINER` com `search_path` fixo e `REVOKE ... FROM PUBLIC`, runtime sem `UPDATE`/`DELETE`.

### API (sob `/api/v1/organizations/{o}/`; RFC 9457, `If-Match`, `Idempotency-Key`, cursor)

| Rota | Capacidade | Efeito |
|---|---|---|
| `GET|PUT automation-settings` | `write_policy.manage` | `{enabled}` da organização (`If-Match`; ligar exige TOTP com a trava `reauth_throttles`; desligar cancela o que não foi entregue). A leitura traz também o teto de validade em vigor e se a escrita offline está ligada (para a tela) |
| `GET automation-authorizations` | `automation.manage` | lista (cursor; `state`, `policy`), cada uma com `inactive_owner` e `last_run` |
| `POST automation-authorizations` | `automation.manage` | cria (`Idempotency-Key`; `{policy_id, rule_id, scope, allow_offline, valid_for_seconds}`) |
| `GET|PUT|DELETE automation-authorizations/{id}` | `automation.manage` | lê; **renova/altera** (`If-Match` = revisão); **revoga** (`If-Match`) |

Erros próprios: `422 policy_not_automatic | rule_not_automatic | policy_not_active | offline_write_not_enabled`, `404` (política, regra ou escopo de outra organização), `409 automation_removed | automation_quota_exceeded`, `400 valid_for_seconds out_of_range`. Auditoria (ids e códigos, nunca conteúdo): `automation.created|renewed|revoked`, `automation_settings.updated` (pessoa); `automation.applied|skipped` (sistema).

### Matriz (T-04)

| Capacidade | Admin. global | Admin. org. | Operador | Leitor |
|---|---|---|---|---|
| `automation.manage` (autorizações) | — (Pergunta 19) | A | — | — |
| `write_policy.manage` (`automation-settings`) | A* | A | — | — |

Nenhuma capacidade nova: `AutomationManage` e `WritePolicyManage` já estão em `catalog!`.

### Fora desta tarefa (dívidas declaradas)

Alerta de `automation.skipped` (consumidor é de 04-T8); reabrir um episódio `skipped` sem renovar a autorização; capacidade medida do passe com milhares de ativos (DEC-015: o candidato é uma consulta por chave, sem teto, mas **não foi medido**); AGENT offline decidir sozinho (DEC-130 #1: segue fora da v1).

## Implementação e prova (13/11/2026, trilha AUTO, slot `e3b`)

### O que entrou, por arquivo

| Arquivo | Conteúdo |
|---|---|
| `Tarantula-SERVER/migrations/0560_automation.sql` (+ linha em `tests/fixtures/migrations.sha256`) | `automation_settings`, `automation_authorizations` + `_revisions` (imutáveis, guarda no molde de `schedule_revisions`), `automation_runs`, `automation_owner_active`, `automation_authorization_check`, `automation_candidates`, colunas `changes.automation_authorization_id/_revision`, `changes_guard` refeito da **única** definição (0230) e `write_authorization_issue` da **última** (0251), política de auditoria do sistema. A 0561 ficou livre (reservada à revisão do Sênior). |
| `src/automation.rs` | o motor: `tick`, `decide`, `run_worker` (religado em `main.rs` só com a chave de assinatura válida). |
| `src/automation_api.rs` | as 7 operações (`automation-settings` GET/PUT, `automation-authorizations` GET/POST/GET id/PUT/DELETE). |
| `src/changes.rs`, `src/write_authorizations.rs` | `confirm_automatic` (o aceite do sistema) e `request_snapshot` (extraído de `confirm`, sem mudar o comportamento dele); `issue` assina o id da autorização de automação e audita sem ator. Auxiliares tornados `pub(crate)`. |
| `src/http.rs`, `src/lib.rs`, `src/main.rs`, `src/service_routes.rs`, `src/audit_read.rs` | toques mínimos: montagem das rotas, módulos, o worker, as 7 linhas `denied`, 3 chaves de detalhe de auditoria. |
| `protocol/admin.openapi.yaml` | 7 operações e 9 esquemas (`openapi_lint`: 0 violação). |
| `crates/api-client`, `crates/cli` (`table.rs`, `dispatch.rs`, `queries.rs`, `parity.json`, `tui/forms_data.rs` regenerado), `docs/arquitetura/ond06/06-T4-cli.md` (inventário gerado por `check_parity.py --atualizar-doc`) | cliente, CLI `tarantula automation-settings|automation-authorizations ...` e TUI (tela `compliance.settings`), paridade estrita 0 violação. |
| `Tarantula-WEB` (`AutomationPanel.vue`, `lib/automation.ts`, `PolicyDetail.vue`, `ComplianceApiController.php`, rotas, testes) | o painel "Correção automática" na aba Regras da política `fix_automatically`: chave da organização (TOTP ao ligar), autorizar, renovar, revogar, estados vazio/erro/sem permissão. |
| `tests/automation.rs` (16), `tests/authorization_matrix.rs`, `tests/administration_without_web.rs` | a suíte e as linhas da matriz (`GET automation-settings`, `GET automation-authorizations`; o global recebe `403` em `automation.manage`). |

### O que a implementação decidiu diferente do rascunho do contrato (o Gerente confirma)

1. A chave da organização é a tabela própria `automation_settings` e a rota `automation-settings`, **não** `write_policy.automation_enabled` dentro de `write-policy`: não muda o corpo de `PUT write-policy` (cliente, CLI, TUI e WEB dele ficam como estão).
2. **Uma tentativa por episódio de violação e por revisão da autorização** (`automation_runs` com chave única). Motivo transitório (ativo ocupado, corrida) não grava e tenta de novo; motivo permanente grava `skipped`. Renovar a autorização reabre os episódios pulados.
3. Validade da autorização de automação: ≤ teto `remediation` em vigor (24 h padrão, 7 dias no máximo; teto `0` ⇒ 24 h e só online). `valid_for_seconds` (60 s a 7 dias) em vez de instante absoluto.
4. Toda rota é `x-service-access: denied` (token nunca administra automação; `AutomationManage` nem é elegível a token).

### Provado e não provado

Banco descartável do `tools/verificar.py` (`TARANTULA_TEST_REQUIRE_DB=1`), `CARGO_TARGET_DIR=C:/tarantula-target-e3b`:

- `run --suites server/automation`: `VERDE | passou 16, falhou 0, ignorado 0` (ponta a ponta até o AGENT receber o job com a autorização assinada; cada condição retirada, com o controle no mesmo cenário; validade vencida e renovada; revogação e desligamento que cancelam só o que o AGENT não tem; ciclo (a 4.ª não nasce); papéis (operador, leitor, global, outra organização, sem sessão); IDOR; teto de validade no limite e acima; TOTP ao ligar; offline degradando para online; histórico imutável, inclusive ao dono; o banco recusando o aceite do sistema sem autorização em vigor, para o runtime e para o dono).
- `run --afetados`: `RESUMO: FALHOU | passou 2088, falhou 4, ignorado 2 | puladas 2 | impedidas 5 | 1659s`. As 4 falhas: `administration_without_web` (grupo novo da CLI sem classificação: corrigido, a suíte passa), `models` (impasse `40P01` com o `TRUNCATE` de outra suíte na tabela de evidência; **verde** isolada, `passou 17`) e 2 de `agent/jobs_e2e` (`authentication_failed` e `rest_pin_mismatch` contra as personas do laboratório, que estavam **fora do ar**: ambiente; não conferi contra a base sem a mudança; falham também isoladas).
- `openapi_lint.py`: `195 caminhos, 278 operações, 21 regras; 0 violação(ões)`. `check_parity.py --estrito --exigir-decisao --verificar-doc`: `278 operações, 277 com CLI, 272 com TUI, 7 isenções, 0 pendentes`, `0 violação(ões)`. `cargo fmt --all -- --check` e `clippy` (agent, api-client, cli, contracts, server): limpos.
- WEB (relato do subagente; conferi só `typecheck` limpo e `test:unit` 315 de 315): phpunit completo `OK (1290 tests)`, `pint` ok, `build` ok, e2e dos guardas `71 passed`.
- **Mutações (8, cada uma quebrada, `server/automation` rodada, restaurada e conferida por hash; todas mortas):** M1 o guarda não pergunta a autorização; M2 a guarda de revisão não limita a validade pelo teto; M3 o `check` não limita a janela pela validade; M4 o `check` aceita revisão que não é a última; M5 o `check` não pergunta a chave da organização; M6 revogar não cancela o que o AGENT não tem; M7 o motor não compara a ação que a autorização nomeia; M8 a API aceita política que não é automática. Sobrevivente: nenhum.

**Não provado:** execução contra a persona SSH/Telnet do laboratório (E3; só *doubles* e o despacho real do AGENT), equipamento real, capacidade (o passe é uma consulta por chave, sem teto, **não medida**), o `write_gate` do AGENT verificando um envelope `automatic` (o `authorized_by` assinado é o id da autorização de automação, como 04-T7 define; o AGENT não o lê), corrida real revogação × aceite (o caminho é a trava consultiva compartilhada; provado por estado, não por intercalação).

### Dívidas

Alerta de `automation.skipped` (consumidor de 04-T8); escolha do escopo na WEB por nome (hoje identificador digitado); texto traduzido dos códigos novos de `last_run` além dos conhecidos; **revisão do Sênior (migração/RLS, autorização, escrita em equipamento) ainda não feita**.
