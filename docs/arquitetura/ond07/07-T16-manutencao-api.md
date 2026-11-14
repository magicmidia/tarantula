> Parte do CONTRATO-OND-07. Um arquivo por tarefa. **Implementado (trilha MAINT, 14/11/2026). Revisão do Sênior: ainda não feita** (obrigatória: migração 0570, autorização, isolamento, contrato; ver "Para a revisão" ao fim). Não confundir com [07-T16-escrita.md](07-T16-escrita.md), que é a tarefa do assinador de escrita; este arquivo é a tarefa de manutenção na API pedida pelo responsável depois do fechamento da OND-07.

## Backup e liberação na API, estado "retido" e tetos da inscrição (07-T16)

Fontes: [07-T5-backup-restauracao.md](07-T5-backup-restauracao.md) (a cerca `restore_hold`, dívida 1 e pergunta ao Gerente), [07-T6-manutencao-upgrade.md](07-T6-manutencao-upgrade.md) (modo manutenção, que **já tem** API e CLI), [07-T8b-escala.md](07-T8b-escala.md), DEC-013, DEC-015, DEC-027, DEC-029, DEC-034, DEC-062, DEC-126 #4, DEC-132. Decisões do responsável que este arquivo executa: (1) estado e liberação da cerca na API e na CLI/TUI, com o mesmo núcleo do console; (2) o estado "retido" nas respostas de versões; (3) tetos máximos nos limites de inscrição. **A tela WEB não é desta tarefa** (trilha seguinte).

### 1. Estado e liberação da cerca (`restore_hold`) na API

**O que a API expõe e o que não.** Duas operações novas, ambas **só Administrador global, pela sessão de uma pessoa** (`x-service-access: denied`; sem token: `401` antes de tudo; papel de organização e token de conta de serviço: `403`):

| Operação | Rota | CLI | TUI |
|---|---|---|---|
| `getRestoreHold` | `GET /api/v1/restore-hold` | `tarantula restore-hold get` | `settings.general:view` |
| `releaseRestoreHold` | `POST /api/v1/restore-hold/release` | `tarantula restore-hold release` | `settings.general:form` |

**Criar e restaurar o pacote (`backup create|verify|restore|check`) NÃO foram para a API**: precisam do papel privilegiado do banco (que o serviço nunca recebe), de `pg_dump`/`pg_restore` e do diretório de artefatos do host; a API roda com o login de runtime, sem nenhum dos três. Ficam no console do host (`tarantula-server backup ...`). O **modo manutenção** (consulta e liga/desliga) **já tinha** API e CLI (`getMaintenance`, `changeMaintenance`, 07-T6) e não mudou: "estado de manutenção" no pedido é isso mais o estado da cerca.

**Desenho (um núcleo, duas portas).** O console chama `release_restore_hold` (0512) pelo papel de recuperação, que só o console tem. O runtime da API não tem privilégio algum sobre a cerca (`tests/backup.rs`: a tabela, `hold_restored_database`, `release_restore_hold` e `record_restore_denial` dão `42501` a ele, e seguem dando). A migração **0570** acrescenta **três rotinas** para o runtime e nada além delas, todas atrás de um predicado interno (`restore_api_actor_ok`, sem `EXECUTE` para ninguém) que o `change_own_password` (0015) já usa como precedente:

| Rotina (runtime) | Faz |
|---|---|
| `restore_hold_status(ator)` | estado, pacote, instantes, quem liberou e o resumo (`restore_hold_view`, interna): em `held` o que uma liberação encontraria agora; em `live` o resumo gravado na liberação |
| `restore_release_from_api(ator, passo TOTP, observação)` | `release_restore_hold` (a mesma rotina do console: reconfere administrador global ativo, consome o passo do TOTP, recusa `55006` com mudança pendente, grava resumo e auditoria `restore.reconciled`) e devolve o estado já lido ali dentro |
| `restore_api_denied(ator)` | audita o código errado como `restore.reconcile_denied` (login digitado, nunca o código), como o console faz |

O predicado exige, ao mesmo tempo: o ator da chamada é o `user_id` do contexto da transação; o contexto diz "administrador global"; existe **sessão viva** desse ator (não revogada, não expirada, ativa nos últimos 15 min) cujo hash é o `session_token_hash` do contexto; e a conta é administrador global **ativo** no banco. Sem isso, `42501` (testado caso a caso). Quem fala com o banco com o login de runtime e não tem sessão de administrador global não libera nada.

**A liberação, ponta a ponta (`src/restore_hold_api.rs`).** `401` (autenticação) → `403` (`require_installation`) → corpo e chave → transação: trava por chave, **replay antes de julgar o código** (a liberação aceita continua idempotente depois de o código ser gasto) → estado deve ser `held` (`409 restore_not_held`) → `changes_to_cancel` deve ser 0 (`409 restore_changes_pending`, com a contagem; **nenhum código é gasto**, como o console recusa antes de pedir qualquer coisa) → trava do login (`429 authentication_throttled`) → TOTP verificado pelo SERVER (errado ou já usado: `403 reauthentication_failed`, conta no bloqueio do login, auditado, nada é liberado) → `restore_release_from_api` → resposta e idempotência na mesma transação.

**Confirmação explícita no contrato** (a liberação é irreversível: uma cerca `live` é final): o corpo exige `confirmation` = a palavra `LIBERAR` (a mesma do console), `note` (1 a 500 caracteres, sem controle, vai à auditoria) e `totp_code` (código **novo** da pessoa; consumido pela liberação) e a rota exige `Idempotency-Key`. Retentar com a mesma chave e a mesma observação devolve a resposta guardada (o código **não** entra na impressão digital: a retentativa pode levar o próximo); a mesma chave com outra observação é `409 idempotency_conflict`.

**`restart_required`.** A liberação nunca liga o canal dos AGENTs (o reinício é a segunda chave, DEC-062/07-T5). A resposta diz `restart_required: true` quando o banco está `live` mas **este processo** subiu retido (`AppState.agent_channel_held`, que `serve` já preenche): a WEB e a CLI mostram "reinicie o SERVER".

**Capacidade e papéis (matriz).** `authorization.rs` ganha, **dentro da macro `catalog!`**, `InstallationCapability` (`restore_hold.read`, `restore_hold.release`) e a regra `installation_rule(global, token de serviço)` com `require_installation`: **só administrador global por sessão de pessoa**. Ficou fora do enum `Capability` de propósito: aquele enum é a tabela de papéis **de uma organização** (`GET /roles`, matriz por papel, dica de menu `role_capabilities`) e a cerca não pertence a nenhuma; pô-la lá faria o administrador global "ter" a capacidade em toda organização e exigiria três linhas `Denied` falsas. Nenhum papel de organização (administrador, operador, leitor) a tem, logo nenhum quebra o isolamento entre organizações. **Não é operação sobre equipamento** (`is_operation`): liberar a cerca não coleta, não abre terminal e não aplica mudança, então não há concessão (DEC-126 #4 vale para operar equipamento; o próprio texto da cerca recusa a liberação enquanto houver mudança que poderia escrever). Auditoria: `restore.reconciled` (ator, observação, resumo) na liberação e `restore.reconcile_denied` na recusa por código; a leitura não é auditada, como toda leitura de dado de instalação (DEC-105).

**Paginação, `ETag`, `If-Match`.** Não se aplicam: o estado é um singleton **sem revisão** (a cerca só vai de `held` a `live` e a liberação é guardada pelo próprio estado, pelo código TOTP novo e pela chave de idempotência); não há lista. Erros: RFC 9457 com `code` estável (`restore_not_held`, `restore_changes_pending`, `reauthentication_failed`, `authentication_throttled`, `idempotency_conflict`).

**Modo manutenção ligado.** `POST /restore-hold/release` é escrita e recebe `503` como as demais (só `PATCH /maintenance`, login e logout passam): desligue a manutenção antes.

### 2. Estado "retido" nas versões (DEC-027)

`ConfigVersion` (lista e detalhe de `GET .../assets/{assetId}/versions`) ganha **`protected: boolean`** (aditivo no OpenAPI, sempre presente, obrigatório na resposta): `true` quando um administrador protegeu a versão da retenção (`PUT .../protection`), que é o que "retida por proteção" quer dizer em DEC-027. Qualquer membro vê (inclusive o leitor: o estado não é segredo e a RLS de `config_version_protections` já deixa o membro lê-lo). O `ETag` do detalhe passa a seguir o corpo (`-p` quando protegida). **Não muda a retenção.** Uma versão apenas **referenciada** por outro recurso (diff, restauração, job em curso, exportação Git) **não** é marcada: aquela guarda é temporária e pertence a quem a segura; marcar misturaria os dois (decisão; se o responsável quiser os dois estados, é campo novo). A estimativa e o "e se" da retenção já contavam `versions_protected`; nada mudou neles.

### 3. Tetos da inscrição (`scale_limits.rs`)

| Variável | Teto novo | Antes |
|---|---|---|
| `TARANTULA_ENROLL_RATE_GLOBAL` | 100000 por janela | 1000000 |
| `TARANTULA_ENROLL_RATE_PER_ADDRESS` | 100000 (e nunca acima do total) | 1000000 |
| `TARANTULA_ENROLL_RATE_WINDOW_SECONDS` | mínimo 1 s (já era), máximo 86400 | igual |
| `TARANTULA_ENROLL_MAX_CONNECTIONS` | 65535 | 1000000 |
| `TARANTULA_ENROLL_MAX_CONNECTIONS_PER_ADDRESS` | 65535 (e nunca acima do total) | 1000000 |
| `TARANTULA_ENROLL_MAX_TRACKED_ADDRESSES` | 1000000 | 10000000 |

**São proteção escolhida na porta sem mTLS, não capacidade nem limite de produto (DEC-015)**; os limites por origem seguem os tetos dos totais (senão o par "máximo por origem + máximo do total" seria incoerente e o teste de pontas não o aceitaria). Documentado em `docs/operacao/escala.md`, `variaveis.json` e `operacao.md` (gerado). **Efeito para quem já configurou**: uma variável acima do novo teto **deixa o `serve` de subir** e o `config check` acusa `scale_limits`/`bad_format` (sem o valor); os ensaios de escala da 07-T8b usaram `TARANTULA_ENROLL_RATE_GLOBAL=1000000` (registrados em [07-T8b-escala.md](07-T8b-escala.md), que não foi reescrito: é o histórico do que se rodou) e o exemplo de `tools/loadgen/README.md` passou a 100000. Frota de 20000 AGENTs numa janela de 60 s cabe com folga em 100000.

### Arquivos

`Tarantula-SERVER/migrations/0570_restore_fence_api.sql` (+ linha em `tests/fixtures/migrations.sha256`), `src/restore_hold_api.rs` (novo), `src/authorization.rs` (`InstallationCapability`, `installation_rule`, `require_installation`), `src/config_versions.rs` (`protected`), `src/scale_limits.rs`, `src/http.rs` e `src/lib.rs` (uma linha cada), `src/service_routes.rs` (duas linhas `Denied`), `protocol/admin.openapi.yaml` (duas rotas, quatro esquemas e `ConfigVersion.protected`), `crates/api-client` (duas operações, os modelos, `ConfigVersion.protected`), `crates/cli` (`table.rs`, `dispatch.rs`, `parity.json`, `tui/forms_data.rs` gerado), testes `tests/restore_hold_api.rs` (novo), `tests/idor_sweep.rs`, `tests/administration_without_web.rs`, `tests/retention.rs`, docs (`docs/operacao/escala.md`, `variaveis.json`, `operacao.md` e `api.md` gerados, `backup-restauracao.md`, `tools/loadgen/README.md`). **Fora da lista literal, tocados porque o item exige**: `docs/arquitetura/ond06/06-T4-cli.md` (inventário gerado por `check_parity.py --atualizar-doc`) e `tools/loadgen/README.md` (o exemplo usava o teto antigo). Sem dependência nova.

### Provado

Verificação de 14/11/2026 (`python -X utf8 tools/verificar.py run ...`, `CARGO_TARGET_DIR=C:/tarantula-target-p2b`, PostgreSQL descartável em Podman do `verificar.py`):

- `run --afetados` (1643 s): 2145 passaram, 1 falhou, 2 ignorados, 7 puladas (alheias). A falha foi `administration_without_web` (o grupo `restore-hold` precisava de entrada em `NOT_SAMPLED`); corrigida e repetida junto de `idor_sweep`, `retention`, `service_access_contract` e `contract`: 73 passaram, 0 falharam.
- Rodada final de `--suites restore_hold_api,migrations_checksums,migration_routine_regression,authorization_matrix,idor_sweep,administration_without_web,service_access_contract,retention,lib`: VERDE COM RESSALVAS, 916 passaram, 0 falharam, 1 ignorado (`contracts`, alheio); `server/restore_hold_api` 9 de 9; `fmt` e `clippy -D warnings` limpos.
- `openapi_lint.py`: 0 violações (280 operações); `check_docs.py`: 0 violações; `check_parity.py --estrito --exigir-decisao --verificar-doc`: 280 operações, 279 com CLI, 274 com TUI, 7 isenções, 0 violações.

O que `tests/restore_hold_api.rs` prova (banco próprio por teste): `401` antes de tudo (token ausente e malformado, corpo lixo); `403` para administrador de organização, operador, leitor e usuário sem organização, em leitura e liberação, sem dizer o que há de errado no corpo; o administrador global lê `held`; banco nunca restaurado é `live` e a liberação dá `409 restore_not_held` sem gastar código; confirmação, observação, código e chave malformados dão `400` com o campo nomeado e não gastam código nem auditam; código errado dá `403`, não gasta o passo, é auditado como `restore.reconcile_denied` sem o código e trava (`429`) a partir da sexta tentativa, inclusive para o código certo; mudança que poderia escrever dá `409 restore_changes_pending` (contagem 1) sem gastar código; a liberação vai a `live`, consome o passo, audita `restore.reconciled` (ator, observação, pacote), mantém a sessão de quem olhou, devolve `restart_required: true` num processo que subiu retido, e a retentativa com a mesma chave replaya sem segunda auditoria (outra observação: `409 idempotency_conflict`; chave nova: `409 restore_not_held`); código já usado dá `403`; tabela vazia lê `held`, a liberação revoga todas as sessões (inclusive a do chamador, `sessions_revoked = 1`) e ainda responde; as três rotinas da 0570 dão `42501` com contexto ausente, sem sessão, sessão de outro usuário, sessão de **outro administrador global**, ator diferente do contexto, usuário não global e flag retida, e as rotinas internas e as do console seguem fechadas ao runtime. `tests/retention.rs`: `protected` verdadeiro só na versão protegida (lista e detalhe, visto por leitor), falso depois de retirar a proteção, `ETag` acompanha. `scale_limits.rs`: teste de valor-limite dos tetos (no teto passa, um acima recusa, janela 0 recusa).

**Mutações (8, arquivo restaurado e conferido por hash em cada uma): 8 mortas.** M1 `installation_rule` admite token de serviço (`server/lib` falha; o clippy também acusa variável sem uso); M2 palavra `LIBERAR` ignorada (1 teste falha); M3 código errado sem contar no bloqueio (1 falha); M4 sem replay idempotente (1 falha); M5 sem a checagem prévia de mudança pendente (1 falha: a contagem do `409`); M6 teto de taxa global voltado a 1000000 (`server/lib` falha); M7 `protected` sempre falso (`retention` falha); M8 (SQL, 0570) predicado aceita a sessão de outro usuário: **sobreviveu na primeira rodada**, porque o `JOIN` com a conta exigia administrador global e escondia a falta (camada redundante); acrescentei o caso "sessão de outro administrador global" e a M8 passou a ser morta. Não mutados: o mapeamento de `42501` para `reauthentication_failed` na liberação e a ordem exata das checagens.

### Não provado e dívidas

- **Tela WEB** (trilha seguinte): a WEB precisa dos tipos (`getRestoreHold`, `releaseRestoreHold`, `ConfigVersion.protected`) e do rótulo "retido".
- **Processo real iniciado retido e liberado pela API**: coberto por partes (o banco `held` e a API de um processo que subiu retido via `with_agent_channel_held`), **não** com o binário `serve` real num banco restaurado de verdade (isso é do `tests/backup.rs` pelo console). Não houve restauração + liberação pela API + reinício.
- **Bloqueio do login por código errado**: cinco códigos errados na liberação travam o login do administrador por 15 minutos (o mesmo mecanismo da troca de senha). Quem tem uma sessão roubada pode, portanto, travar o login do dono (negação de serviço de conta, não elevação); existe o precedente e o console de recuperação (DEC-062) é a saída. Decisão de produto se quiser um bloqueio só da liberação.
- `doctor` e `config check` ainda não mostram o banco `held` como `degraded` (dívida 2 da 07-T5, não era desta tarefa).
- Capacidade nunca medida (DEC-015): os tetos são proteção, não medida.

### Para a revisão do Sênior (obrigatória)

Pontos de risco que pedem olhar: (1) o predicado `restore_api_actor_ok` e se o contexto de sessão do runtime é confiável o bastante para uma rotina que **libera** a cerca (é o mesmo grau de confiança que `change_own_password` e `consume_totp_step` já têm; um runtime comprometido que forje contexto **e** tenha sessão viva de administrador global ainda precisa de um passo de TOTP maior que o último, que o servidor, não o banco, verifica); (2) o mapeamento de `42501` do banco para `reauthentication_failed` na liberação (um código gasto entre a leitura e a liberação); (3) `restart_required` depende de `agent_channel_held`; (4) a ordem `replay → estado → mudança pendente → trava → código` e se algum ramo gasta o passo sem liberar; (5) o `ETag` do detalhe da versão.
