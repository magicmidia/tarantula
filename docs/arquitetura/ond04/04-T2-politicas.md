> Parte do [CONTRATO-OND-04](../CONTRATO-OND-04.md) (índice, matriz de permissões, regras transversais e perguntas abertas). Um arquivo por tarefa: trilhas paralelas editam arquivos diferentes. **Rascunho (04-T1), corrigido após a revisão do Sênior.**

## Domínio de políticas (04-T2)

Fontes: DEC-016/017/019/129 (P-40), [ARQUITETURA](../ARQUITETURA.md) "DeviceModel e Policy" e "Conformidade…", roadmap 3.4, 03-T3 (modelos, `Param::accepts`, `pattern::compile`), 03-T15 (diff). Código novo: `Tarantula-SERVER/src/policies.rs` (+ `policies_api.rs` se passar de ~1 500 linhas), migração `0200_policies.sql`, `tests/policies.rs`. Dono dos arquivos compartilhados: Integrador.

### Princípios

- **A política descreve o que avaliar; não transporta comando.** A correção é uma **referência** a uma ação publicada do modelo (`remediation.action` + parâmetros literais); o comando é renderizado do modelo (T5), nunca vem da política.
- **Revisão publicada é imutável.** Mudar é publicar a revisão seguinte; restaurar uma versão antiga é criar um rascunho a partir dela e publicá-lo (a antiga não é tocada).
- Sem linguagem de programação: só os tipos de regra abaixo, regex de tempo linear e tetos fixos. Conteúdo de equipamento nunca vira regra sem passar pela importação (T4), que só produz **candidatos**.

### Documento `tarantula.policy/v1`

Todas as estruturas recusam chave desconhecida; versão de esquema diferente: `unsupported_schema` antes de qualquer outra leitura (mesma disciplina do modelo). Limites: documento ≤ 256 KiB, aninhamento ≤ 8, ≤ 200 regras, regex ≤ 512 bytes de fonte e compiladas por `device_model::pattern::compile` (o mesmo código e tetos do AGENT; fonte única de "regex abusiva"), ≤ 128 regex por revisão.

| Campo | Obrig. | Conteúdo |
|---|---|---|
| `schema` | sim | exatamente `tarantula.policy/v1` |
| `name` | sim | 1–80 caracteres, sem controle; único por organização sem caixa |
| `description` | não | ≤ 500 |
| `scope` | sim | `{all:true}` **ou** `{tags_any:[≤20], sites:[≤50 ids], models:[≤20 ids de modelo publicado]}` com ao menos uma lista não vazia; combinação por **E** entre listas e **OU** dentro de cada uma. Escopo vazio é recusado (nunca "tudo" por omissão) |
| `mode` | sim | `alert` · `fix_with_approval` · `fix_automatically` (P-47: só vale se T7 permitir; ver "Modo") |
| `frequency_seconds` | sim | 300 a 604 800 (reavaliação periódica; materializa a agenda `policy_evaluation`, T12) |
| `default_severity` | sim | `critical` · `medium` · `low` (Pergunta 5) |
| `max_data_age_seconds` | não | idade máxima da coleta/fato para valer; padrão 604 800 (7 d, provisório); acima disso `insufficient_data` |
| `rules` | sim | 1 a 200 regras (abaixo) |

Regra: `{id, title, severity?, kind, …campos do tipo, when?, remediation?, auto?}`. `id` `[a-z][a-z0-9_]{0,31}` único na revisão e **estável entre revisões** (o histórico e as exceções o referenciam). `title` ≤ 120.

| `kind` | Campos | Semântica (sobre a representação **sanitizada normalizada**) |
|---|---|---|
| `lines_present` / `lines_absent` | `lines:[1..50 de {text, match: exact\|regex}]` | cada linha precisa (não pode) existir; `exact` compara a linha inteira sem espaços nas pontas; **todas** precisam casar |
| `block_present` / `block_absent` | `open: regex`, `extent: {by:"indent"}\|{by:"delimiter", close: regex}`, `contains?: [linhas]`, `forbids?: [linhas]` | o bloco que abre em `open` existe e contém/não contém linhas. Delimitação **na regra** (o esquema de modelo v1 não define blocos; Pergunta 6) |
| `count` | `pattern: regex`, `min?`, `max?` (≥ 1 limite, ≤ 100 000) | número de linhas casadas |
| `fact` | `fact: nome`, `op`, `value?` | `equals`, `not_equals`, `present`, `absent`, `in` (≤ 20), `matches` (regex), `gte`/`lte` (só inteiros). Tipo do fato é o JSON de `asset_facts` (string, inteiro, booleano); tipo diferente do esperado é `error`, não `violation`. Sem comparação de versão de firmware na v1 |

`when` (opcional): lista de condições de `fact` (as mesmas); se falsa, a regra é `not_applicable`. `expected_text` não é campo: o "texto esperado" é a própria `lines`/`contains`. `evidence_lines` ≤ 20 por resultado (T3).

`remediation` (opcional): `{action: nome, params: {nome: valor-literal}}`. No **publicar**: a ação precisa existir em todo modelo nomeado em `scope.models` (sem `models`, é verificada por ativo na prévia de T5; ativo cujo modelo não a tem fica `violation` com `remediation_unavailable`, nunca aplicada); cada valor passa por `Param::accepts` do modelo; todo valor literal (e todo `text` de regra) passa pela varredura de segredos: suspeita ⇒ `400 secret_suspected` (parâmetro secreto **não existe** na v1; a mudança que exigiria segredo não é expressável, e o modelo não tem esse tipo). `auto: true` é o **opt-in por regra** (P-47); sem ele a regra nunca é corrigida automaticamente, qualquer que seja o `mode`.

### Estados

Revisão: `draft` → `published` (uma vez). Política (`policy_state`): `active` → `retired` (final). Em termos do roadmap: rascunho/publicada/retirada.

| Transição | Condição | Proibido (gatilho + `UPDATE` condicional + teste) |
|---|---|---|
| (nada) → `draft` rev. 1 | `policy.manage`; documento estruturalmente válido (o rascunho nunca guarda documento inválido; a publicação confere o resto) | dois rascunhos da mesma política (índice único parcial); criar em organização suspensa |
| `draft` editável | `PUT …/draft` com `If-Match` | editar `published`; mudar `rules[].id` já publicado para outra regra (aviso, não bloqueio: o id passa a ser regra nova) |
| `draft` → `published` | validação completa (compilar toda regex, ações, escopo, varredura), revisão = anterior + 1 sem lacuna, `published_by` = usuário atuante, escopo resolvido em lotes na avaliação (**sem teto de ativos**, DEC-015; o tamanho vira dado de simulação, T4) | publicar vazio, sem regra, com erro; republicar; voltar a `draft`; `UPDATE`/`DELETE` de revisão publicada (nem o dono: gatilho) |
| `active` → `retired` | `policy.manage`; interrompe avaliação nova, **preserva** resultados e histórico | reativar (final); excluir; publicar em política retirada |

Rascunho abandonado não se apaga: `DELETE …/draft` (só `draft`, só quem tem `policy.manage`) o remove; nada mais é apagável.

### Modo e automação (P-47)

`mode` e `auto` só **declaram intenção**. Correção automática acontece somente quando **todas** valem: organização com automação ligada (`write_policy`, T7), regra com `auto: true`, política `fix_automatically`, autorização de automação vigente cobrindo o ativo (T7) e a lista de travas de T5. Publicar uma política automática **não** liga nada e não exige TOTP; ligar a automação da organização exige (T7).

### Dados (migração 0200)

`policies` (identidade: id, organização, nome único sem caixa, criador), `policy_revisions` (id, política, `revision`, `status`, `row_version` (só do rascunho: +1 a cada `PUT`), `document` jsonb, `document_sha256`, autor, `published_at`; conteúdo congelado por gatilho depois de `published`; no máximo um `draft` por política; revisão = próxima), `policy_state` (política, `status active|retired`, `current_revision`, `retired_at/by`), `policy_exceptions` (id, política, regra ou nulo = todas, ativo, motivo ≤ 300, `valid_until` **obrigatório**, `created_by`, `revoked_at/by`). Exceção: validade ≤ 180 dias (provisório), no futuro; dentro da validade a regra vira `not_applicable (excepted)` (T3, nunca `compliant`).
RLS `FORCE`; runtime sem `UPDATE` de conteúdo, sem `DELETE` (salvo o `draft` por rotina). Rotinas `SECURITY DEFINER` com `search_path` fixo e `PTA20`: `policy_publish`, `policy_retire`, `policy_restore_draft`, `policy_draft_discard`.

### API (sob `/api/v1/organizations/{o}/`)

| Rota | Capacidade | Efeito |
|---|---|---|
| `GET policies` | `policy.read` | lista com cursor; filtros `status`, `q`, `mode`; revisão corrente, contagem de regras |
| `POST policies` | `policy.manage` | cria política + rascunho 1 (`Idempotency-Key`) |
| `GET policies/{p}` | `policy.read` | política, revisão corrente, rascunho existente; `ETag` = `row_version` do rascunho (incrementa a **cada** `PUT`; o `revision` do rascunho é o número da próxima revisão e não muda entre `PUT`s, logo não serve de ETag) ou, sem rascunho, `document_sha256` da revisão corrente |
| `GET policies/{p}/revisions` e `…/{n}` | `policy.read` | histórico e documento (cursor) |
| `GET policies/{p}/revisions/diff?from=&to=` | `policy.read` | diff de texto do JSON canônico (módulo 03-T15; sem lógica nova) |
| `PUT policies/{p}/draft` | `policy.manage` | substitui o rascunho (`If-Match`) |
| `POST policies/{p}/draft` | `policy.manage` | cria rascunho a partir de `{from_revision}` (restaurar versão; falha se já houver rascunho) |
| `DELETE policies/{p}/draft` | `policy.manage` | descarta o rascunho |
| `POST policies/{p}/publish` | `policy.manage` | publica (`If-Match` = `row_version` do rascunho que a pessoa viu); `409 policy_draft_changed` se o `row_version` atual difere do `If-Match` (alguém fez `PUT` depois), sob a trava da política; sem rascunho ⇒ `404`; `If-Match` ausente segue a convenção do CONTRATO-OND-03 |
| `POST policies/{p}/retire` | `policy.manage` | retira |
| `POST policies/{p}/duplicate` | `policy.manage` | nova política (`{name}`) com rascunho copiado da corrente |
| `GET|POST policies/{p}/exceptions`, `DELETE …/{e}` | `policy.read` / `policy.manage` | exceções; `POST` valida ativo no escopo da organização (outra organização `404`) |

Simulação, importação e geração por diferenças: [04-T4](04-T4-simulacao-importacao.md). Resultados e conformidade: [04-T3](04-T3-avaliacao.md).

### Matriz (T-04) das rotas desta tarefa

| Capacidade | Admin. global | Admin. org. | Operador | Leitor |
|---|---|---|---|---|
| `policy.read` | A | A | A | A |
| `policy.manage` | A* | A | — | — |

Células da matriz de teste: cada rota × 4 papéis × (própria, B, suspensa, vínculo revogado, sem sessão, sessão revogada). Operador com **grant** `change.apply` continua negado em `policy.manage` (capacidade não é grant).

### Auditoria (sem conteúdo do documento, só identificadores e contagens; DEC-105)

`policy.created|draft_updated|draft_discarded|published|retired|duplicated|draft_restored`, `policy_exception.created|revoked`; negadas e leitura do Administrador global sem vínculo (`policy.listed|read`).

### Invariantes de segurança

1. Regex só por `pattern::compile`; documento hostil (regex de 513 bytes, `(a+)+$` aceita e inofensiva, lookaround recusado, casamento vazio recusado) rejeitado **inteiro** na criação do rascunho, não só na publicação.
2. Escopo cruzado: `tags/sites/models/ativo` de outra organização ⇒ `404` (nunca "não encontrado em silêncio").
3. Nada de segredo: varredura na escrita; os campos livres (`title`, `text`, `params`, `reason`) têm tamanho e vocabulário limitados.
4. Revisão publicada congelada **no banco**: o teste conecta como runtime **e como dono** e tenta `UPDATE`/`DELETE`.
5. Concorrência: duas publicações simultâneas do mesmo rascunho produzem uma só revisão (trava por política, recalculo sob a trava).
6. Organização suspensa: leitura segue conforme DEC-067; criação/edição/publicação `403`.

### Provas exigidas

`tests/policies.rs` (banco descartável, `REQUIRE_DB=1`): ciclo completo e transições proibidas (cada uma por API e por SQL); revisão publicada intocável (dono incluso); escopo de outra organização; regex abusiva; `secret_suspected` com controle positivo; exceção sem validade/no passado/acima do teto recusada; corrida de publicação; **`PUT` após a leitura muda o ETag e a publicação com o ETag antigo recebe `409 policy_draft_changed` (e a com o novo, 200)**; idempotência (mesma chave, corpo diferente `409`); isolamento (RLS) entre duas organizações; matriz. **Mutações:** congelamento da revisão (gatilho), "uma só rascunho", validação do `models` do escopo, varredura de segredo, teto da exceção, `policy.manage` dada ao Operador.

### Riscos e dívidas previstas

Regras por bloco dependem de indentação e podem errar em CLIs com formatos próprios (documentar por modelo, E3 só no laboratório); política em vários escopos (Pergunta 4); `fact` sem comparação de versão limita regras de firmware (reservado).

## Implementação e prova (04-T2, Pleno)

Estado: implementado e provado contra o banco descartável (resultados abaixo); **a revisão do Sênior (migrações/RLS, parser de regex, isolamento) ainda não foi feita**. Nada aqui avalia política (T3), importa/simula (T4) nem aplica correção (T5).

### O que entrou, por arquivo

| Arquivo | Conteúdo |
|---|---|
| `Tarantula-SERVER/crates/contracts/src/policy.rs` | Esquema `tarantula.policy/v1`: leitura estrita (`device_model::parse_value`: chave repetida, número não inteiro, tetos de bytes/nós), esquema conferido primeiro, aninhamento ≤ 8, forma canônica e SHA-256, regras por tipo, expressões regulares só por `pattern::compile`. O erro é um código estável com a posição da regra, nunca texto do documento. |
| `Tarantula-SERVER/migrations/0200_policies.sql` | Tabelas `policies`, `policy_revisions`, `policy_state`, `policy_exceptions`; gatilhos de congelamento (valem para o dono); RLS `FORCE`; 8 rotinas `SECURITY DEFINER` (`policy_create`, `_draft_save`, `_draft_restore`, `_draft_discard`, `_publish`, `_retire`, `_exception_create`, `_exception_revoke`) mais o portão `policy_authorize`; o runtime só lê. |
| `Tarantula-SERVER/src/policies.rs` | Verificação do documento contra o mundo (sites da organização, modelos, ação e parâmetros da correção), varredura de segredos, mapa dos erros das rotinas para problemas, projeções (ETag). |
| `Tarantula-SERVER/src/policies_api.rs` | As 15 rotas (abaixo) sobre `PolicyRead`/`PolicyManage`. |
| `Tarantula-SERVER/protocol/admin.openapi.yaml` | As 15 operações e os esquemas `Policy*`; lint com 0 violações. |
| `authorization.rs`, `roles.rs`, `audit_read.rs`, `lib.rs`, `http.rs`, `tests/authorization_matrix.rs`, `tests/fixtures/migrations.sha256`, `crates/contracts/{Cargo.toml,src/lib.rs}`, `Cargo.lock` | Toques mínimos: capacidade `PolicyRead` (uma linha em `catalog!`, todos os papéis), rótulo, chaves de auditoria (`exception_id`, `from_revision`, `policy_id`, `row_version`, `rule_count`, `rule_id`), montagem, 15 linhas na matriz (7 papéis × 6 condições), manifesto, e a dependência **de caminho** `tarantula-device-model` em `contracts` (crate do próprio workspace; o `Cargo.lock` ganha só essa aresta; nenhum pacote externo novo). |
| `tests/policies.rs`, `tests/policies_support/mod.rs` | A suíte de banco e os fixtures (a matriz também os usa). |

### Decisões que o contrato deixava abertas (o Gerente confirma; as numéricas são provisórias)

1. **O nome é a identidade.** O documento de toda revisão traz o nome da própria política (o gatilho confere); um `PUT` com outro nome é `400 name_immutable`. Não há renomear na v1.
2. **Organização suspensa: toda mutação é `403`, inclusive para o Administrador global** (invariante 6). É mais estrito que `sites`/agendas, onde o global ainda muta; a leitura do global segue e é auditada (`policy.read`/`policy.listed`). Está na matriz como linha própria.
3. **Segredos: só valores literais** (texto exato de linha, valor de fato, parâmetro de correção, motivo de exceção). Nome, título, descrição e **fonte de regex não** são varridos: a heurística de `git_export::scan` recusaria "enable secret configurado" num título. Um segredo digitado ali, ou dentro de um padrão, **não é detectado** (melhor esforço, como o scan).
4. **`scope.models`** são ids de modelo (`model_id`); a ação da correção é conferida na **versão mais nova** publicada de cada um, e os parâmetros têm de ser exatamente os declarados, cada valor passando por `Param::accepts`. Modelo desconhecido `422 model_not_found`; site de outra organização `404` (com `site_index`). Sem `scope.models` a referência não é conferida aqui (T5).
5. `block_absent` não aceita `contains`/`forbids` (o bloco simplesmente não existe); campo que não é do tipo da regra é `fields_do_not_match_kind`. Tetos novos: `when` ≤ 10, `count` ≤ 100 000, texto/valor ≤ 512/256, `max_data_age_seconds` 60 a 2 592 000 (30 d, provisório, DEC-014).
6. **`DELETE …/draft`**: `If-Match` opcional (o lint CONC-01 o exige onde o caminho devolve ETag); só o rascunho; a **única** revisão de uma política nunca publicada não é descartada (`409 only_revision`).
7. **Diff** aceita `draft` como lado; compara o documento canônico formatado (uma chave por linha) com o mesmo `diff::compare`, sem lógica nova.
8. **`Idempotency-Key` em toda mutação**; a repetição devolve o corpo salvo (a visão da política, que traz até 2 documentos: o registro de idempotência pode chegar a ~512 KiB; dívida).
9. **Exceção**: `rule_id` tem de existir na revisão corrente; a política tem de estar publicada e ativa; revogar é a única mudança e vale também em política retirada; teto de 180 dias pelo relógio central (gatilho e pré-checagem com motivo).
10. **Ordem das respostas**: `401`, organização `404`, capacidade `403`, organização suspensa `403`, e só então `Idempotency-Key`/`If-Match` (`400`/`428`) e corpo (`413`/`400`/`404`/`422`).
11. **Correção automática (P-47)**: T2 só **declara** (`mode` sem padrão, `auto` por regra e só com `remediation`); o opt-in da organização é de T7 e **não existe ainda**: a prova aqui é só do lado da regra.

### Rotas (fonte: `protocol/admin.openapi.yaml`, lint 0)

`GET|POST policies`, `GET policies/{p}`, `GET policies/{p}/revisions`, `…/revisions/diff`, `…/revisions/{n}`, `PUT|POST|DELETE policies/{p}/draft`, `POST …/publish`, `…/retire`, `…/duplicate`, `GET|POST …/exceptions`, `DELETE …/exceptions/{e}`. Erros próprios: `policy_name_exists`, `policy_retired`, `draft_exists`, `no_draft`, `policy_draft_changed` (publicar), `only_revision`, `policy_not_published`, `rule_not_found`, `validity_out_of_range`, `secret_suspected`, `diff_budget_exceeded`, `diff_busy`; defeito do documento: `400` com `errors.document = <código>` e `rule_index`.

### Prova (executado em 10/11/2026, banco descartável do `tools/verificar.py`, `TARANTULA_TEST_REQUIRE_DB=1`)

Comandos e saída literal (as contagens são as do comando, não escritas à mão):

- `python -X utf8 tools/verificar.py run --suites policies,authorization_matrix,authorization,roles,audit_read,contract,rls,runtime_guard,migrations_checksums,recovery_material,collections_api,sites,schedules,operations_require_grant,operator_grants,retention,git_export,server/lib,contracts/lib,device-model/lib`: `RESUMO: FALHOU | passou 524, falhou 0, ignorado 0 | puladas 1 em 1 suíte(s) | impedidas 0 | 285s`. O "FALHOU" é só o alvo `--bin tarantula-server`, que o cargo não conseguiu executar (`O sistema não pode encontrar o arquivo especificado`: outro worktree limpou o `target` compartilhado no meio da execução); reexecutado sozinho: `cargo test --offline -p tarantula-server --bin tarantula-server` → `0 tests ... ok`. A suíte pulada é `TARANTULA_TEST_SMALL_VOLUME` (de outra área). `server/compartilhado(14)` = 208 testes de banco, nenhum ignorado; inclui os 15 de `policies` e a matriz.
- `migration_agent_certificates,migration_agent_lifecycle,migration_normalized_usernames,migration_remote_password_check,bootstrap,console_bootstrap`: `VERDE | passou 6, falhou 0, ignorado 0`. `agent/lib`, `agent/proto_in_sync`, `agent/artifacts_proto_in_sync`, `contracts/agent_session_v1_1`: `VERDE | passou 200, falhou 0, ignorado 0`.
- `python -X utf8 Tarantula-SERVER/tools/openapi_lint.py`: `96 caminhos, 144 operações, 20 regras; Resumo: 0 violação(ões)`. `cargo fmt --all -- --check`: sem diferença. `cargo clippy --offline --workspace --all-targets -- -D warnings`: limpo.
- Um `--afetados` completo foi tentado e **abandonado**: o cargo falhou em 54 alvos pelo mesmo motivo (alvo compartilhado limpo por outro worktree), então não vale como evidência; no lugar rodei as suítes acima. **Não executado:** as demais suítes do AGENT (e2e, coletores, laboratório); nenhuma depende desta mudança além da aresta de `Cargo.lock` (compilam: clippy do workspace).

O que a suíte `tests/policies.rs` prova (cada recusa com um controle positivo no mesmo cenário):

| Caso | Onde |
|---|---|
| Ciclo rascunho, publicada, restaurada como novo rascunho, retirada; numeração sem lacuna; histórico sem documento; diff; duplicar (também de política retirada); filtros | `a_policy_goes_from_draft_to_published_to_restored_to_retired` |
| ETag = `row_version` (muda a cada `PUT`; o número da revisão não muda); publicar com o ETag antigo `409 policy_draft_changed`, com o novo `200`; `PUT` velho `412`, sem `If-Match` `428`; descarte velho `412` | `the_etag_moves_with_every_save_and_a_stale_one_cannot_publish` |
| Corrida: duas publicações do mesmo rascunho com a trava da política segurada por fora até as duas esperarem (`pg_locks`), depois soltas: uma `200`, a outra `404 no_draft`, **uma** revisão publicada | `two_publications_of_one_draft_make_one_revision` |
| Revisão publicada imutável para o runtime (sem privilégio) **e para o dono** (gatilho `42501`), incluindo mudar só `updated_at`/`published_at`/`author_id`; identidade e estado congelados; dois rascunhos `23505`; salto de `row_version` e lacuna de revisão recusados | `a_published_revision_is_frozen_for_the_runtime_and_for_the_owner` |
| Transições proibidas por SQL (reativar, revisão em política retirada, documento de outra política ou outro esquema) | `the_states_only_move_forward_by_the_api_and_by_sql` |
| Site de outra organização `404` (`site_index`) e nada gravado; o mesmo recheque **na publicação** (rascunho com site alheio gravado por outro caminho não publica); modelo desconhecido `422` | `a_site_of_another_organization_is_not_found_and_nothing_is_stored` |
| Correção: ação inexistente, parâmetros a mais ou a menos, valor recusado pelo tipo, campo `commands` (não existe) | `a_correction_references_an_action_of_the_models_in_scope` |
| Regex de 513 bytes, lookaround, casamento vazio recusados **inteiros** na criação e no `PUT` (rascunho intacto); `(a+)+$` e 512 bytes aceitos; chave desconhecida/repetida, outro esquema, sem `mode`, escopo vazio, `auto` sem correção, 256 KiB e acima do limite da rota | `an_abusive_document_is_refused_whole_on_create_and_on_save` |
| `secret_suspected` (linha, parâmetro, fato, `PUT`, motivo de exceção) sem eco do segredo e **varredura ponta a ponta** (revisões, auditoria, respostas guardadas, exceções) que acha 0; a mesma varredura **acha** o segredo plantado por SQL | `a_secret_in_a_literal_value_is_refused_and_leaves_no_trace` |
| Exceção sem validade, no passado, a 181 dias recusadas (API e banco, dono incluso); 179 dias e regra existente aceitas; regra inexistente, ativo de outra organização, política não publicada; revogar é a única mudança, uma vez, auditada uma vez | `an_exception_needs_an_explicit_validity_within_the_ceiling` |
| Isolamento: leitura e escrita cruzadas `404`; mesmo nome em duas organizações; nome repetido sem caixa `409`; RLS `FORCE` nas 4 tabelas; contexto de B não lê as revisões de A; rotina com organização diferente do contexto `PTA20`; operador e leitor chamando a rotina `42501` (o papel é decidido também no banco) | `one_organization_never_sees_or_touches_anothers_policies` |
| Papéis e sem sessão; organização suspensa: toda mutação `403` (global incluso), leitura do global auditada, rotina `PTA30`, e volta a funcionar ao reativar | `operators_and_readers_read_and_never_write_policies`, `a_suspended_organization_changes_no_policy_...` |
| Idempotência (mesma chave e conteúdo = mesma resposta; outro conteúdo `409`; sem chave `400`) e auditoria de cada mutação sem o conteúdo do documento | `a_repeated_key_returns_the_same_answer_...`, `every_mutation_is_audited_...` |
| Matriz T-04: 15 rotas por 7 papéis por 6 condições (própria, outra organização, suspensa, vínculo revogado, sem sessão, sessão revogada), operador com todas as grants incluído | `authorization_matrix.rs` (`ENDPOINTS`) |

### Mutações (8; uma proteção por vez, suíte da área, restauração conferida por hash)

| # | Mutação | Resultado |
|---|---|---|
| 1 | gatilho `policy_revisions_guard`: tirar a recusa de `UPDATE` em revisão publicada | **sobreviveu na 1.ª tentativa** (os outros ramos do gatilho recusavam as mesmas instruções por outro motivo); virou teste (`UPDATE` só de `updated_at`/`published_at`/`author_id`) e **morreu** |
| 2 | `check_references`: não achar site ausente (escopo cruzado) | morta (`a_site_of_another_organization_...`) |
| 3 | parser: `Regexes::compile` não compila (regex abusiva) | morta (API e `contracts/lib`) |
| 4 | parser: `auto: true` sem `remediation` aceito (opt-in por regra) | morta (API e `contracts/lib`) |
| 5 | RLS: `policy_readable` sempre verdadeiro | morta (`one_organization_...`) |
| 6 | ETag da política = número da revisão do rascunho, não `row_version` | morta (`the_etag_moves_...`) |
| 7 | `Capability::PolicyManage` permitido ao Operador em `role_rule` | morta pela tabela (`the_central_decision_...`, `roles`); **a matriz por rota não a pegou**: a rotina do banco ainda recusa o operador (`42501`). Redundância deliberada, provada em `one_organization_...` |
| 8 | `scan_secrets` deixa de recusar | morta (unitário e API) |

Fora do limite de 8, **sem mutação** (cobertos pelos testes acima, mas não quebrados de propósito): "uma só rascunho" (índice único), validação de `models` do escopo, teto de 180 dias da exceção (gatilho e pré-checagem, duas camadas), e as duas camadas da publicação com ETag velho (o teste do handler e a rotina `PTA35` dão a mesma resposta: redundância deliberada; só a trava da corrida isola a rotina).

### Não provado e dívidas

- **Revisão do Sênior pendente** (RLS, rotinas `SECURITY DEFINER`, parser de regex, isolamento). Não houve revisão cruzada.
- Auditoria de **mutação negada** (o contrato lista "negadas"): não existe molde no SERVER para auditar `403` de capacidade; só leitura do global sem vínculo (`policy.read`/`policy.listed`) e mutações concluídas são auditadas. Decisão do Gerente se entra.
- A varredura de segredos é melhor esforço e **não cobre** nome, título, descrição nem fonte de regex (decisão 3); um falso positivo é possível em valor literal como "snmp-server community public" e obriga a reescrever como regex.
- O registro de idempotência guarda a visão da política (até 2 documentos de 256 KiB): custo de armazenamento sem retenção própria (a das chaves de idempotência é de outra área).
- Sem comparação de versão de firmware em `fact` (reservado, contrato); regra por bloco depende de indentação e de CLIs; nada disso foi exercitado contra equipamento (E3 só no laboratório; nada aqui declara compatibilidade).
- `max_data_age_seconds`, `when` ≤ 10, teto de 180 dias e demais tetos são provisórios (DEC-015: sem capacidade medida); sem teto de escopo ou de política por organização (DEC-015).
- O nome não pode ser alterado (decisão 1); renomear exigiria uma tabela de nomes por revisão e a unicidade a acompanhar.
- Telas WEB (04-T13) e avaliação (04-T3) dependem desta API e não foram tocadas.
