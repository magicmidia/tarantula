> Parte do [CONTRATO-OND-04](../CONTRATO-OND-04.md) (índice, matriz de permissões, regras transversais e perguntas abertas). Um arquivo por tarefa: trilhas paralelas editam arquivos diferentes. **Rascunho (04-T1). Implementado em 04-T4 (Pleno): ver [Implementação e prova](#implementação-e-prova-04-t4-pleno); o texto acima segue sendo o contrato e o que a implementação decidiu diferente está lá. Revisão do Sênior ainda não feita.**

## Simulação e importação de referência (04-T4)

Fontes: roadmap 3.4 ("simulação sem efeito", "Importar de referência", "Gerar política a partir das diferenças"), [04-T2](04-T2-politicas.md) (documento), [04-T3](04-T3-avaliacao.md) (motor puro), 03-T15 (diff), 03-T17 (varredura de segredos). Código: `Tarantula-SERVER/src/policy_simulation.rs`, migração `0220_policy_simulation.sql`, `tests/policy_simulation.rs`.

### Simulação

Pergunta que responde: "se eu publicar este rascunho, quantos ativos violam cada regra?". Roda o **mesmo** `evaluate_asset` de T3 sobre os dados correntes, com a revisão a simular (rascunho ou revisão `n`), e **não produz efeito**: não escreve `compliance_*`, `evaluation_runs`, alertas, mudanças, notificações, outbox nem auditoria de domínio além de `policy.simulated`; não abre conexão de rede nem chama o AGENT.

Para paginar sem recalcular e sem efeito sobre os dados canônicos, o resultado fica numa **tabela de rascunho própria** (`policy_simulations` + `policy_simulation_hits`), com `expires_at` = +1 h e purga pelo agendador (item a item). Teste de "sem efeito" compara um *hash* das tabelas de T3/T5/T8/outbox antes e depois e prova que nenhum soquete foi aberto (injeção de conector que falha o teste).

| Item | Regra |
|---|---|
| Estados | `running` → `completed` \| `failed` \| `cancelled`; `completed`/`failed`/`cancelled` finais; expirada some. Cancelar entre lotes de 200 ativos |
| Concorrência | no máximo 2 simulações em andamento por organização e 1 por política (excesso `429 simulation_busy`); mesma `Idempotency-Key` devolve a mesma simulação |
| Limites | ≤ 5 000 acertos guardados por regra e por simulação (excedeu: `truncated: true` e a **contagem total continua exata**); o teto vale para o armazenamento, não para o escopo (DEC-015) |
| Conteúdo | `counts` por regra e `outcome` (as 5 saídas, incluindo `insufficient_data` à vista), `affected` paginado por (regra, ativo) com `outcome`, severidade, **evidência sanitizada** (≤ 5 linhas), `parse_errors` (regex/ação/escopo inválidos com ponteiro JSON: a simulação **falha a regra**, não a simulação) |
| Escopo e acesso | só ativos da organização; `policy.manage`; modelos do escopo precisam estar publicados |

Retorno consumido pelo assistente de 3 etapas (T13): "N dispositivos no escopo", "já cobertos por outra política: M" (Pergunta 4), contagens por regra, lista afetada.

### Importar de referência e gerar a partir das diferenças

Funções **puras** que só produzem **candidatos** a regra; nada é gravado: o usuário os revê e coloca no rascunho (`PUT draft`).

- `POST policies/{p}/import-reference` `{asset_id, version_id?}`: candidatos a partir da representação **sanitizada normalizada** de uma versão do ativo (a corrente por padrão): cada bloco de nível superior vira `block_present`, cada linha isolada vira `lines_present` (agrupadas por palavra-chave), marcadas `selected: false`. ≤ 200 candidatos; excedente informado em `omitted`.
- `POST policies/{p}/from-diff` `{asset_id, from_version, to_version}`: linhas acrescentadas ⇒ `lines_present`; removidas ⇒ `lines_absent` (diff de 03-T15, normalizado). ≤ 200 candidatos.

Regras de segurança: (1) só a representação sanitizada é lida (`artifact.read`) e a varredura de segredos descarta qualquer linha suspeita, contada em `skipped_sensitive`; linha que o modelo marca como volátil (`volatile_lines`) também é descartada (relógios, contadores); (2) o texto do equipamento é **dado**: vira `text` literal de regra com `match: exact`; nunca vira regex, `remediation` ou parâmetro (o candidato não sugere ação de correção); (3) ativo/versões de outra organização `404`; (4) a rota exige `policy.manage` **e** acesso de leitura ao artefato sanitizado do ativo (mesmo guard de `diff_api`); versão excluída/retida ⇒ `410` como no diff.

### API (sob `/api/v1/organizations/{o}/`)

| Rota | Capacidade | Efeito |
|---|---|---|
| `POST policies/{p}/simulate` | `policy.manage` | `{source: "draft"\|{revision:n}}` ⇒ `202` + `simulation_id` (`Idempotency-Key`) |
| `GET policies/{p}/simulations/{id}` | `policy.manage` | estado, contagens, `parse_errors` |
| `GET policies/{p}/simulations/{id}/affected` | `policy.manage` | acertos (cursor; filtros `rule`, `outcome`) |
| `POST policies/{p}/simulations/{id}/cancel` | `policy.manage` | cancela |
| `POST policies/{p}/import-reference` | `policy.manage` | candidatos (nada gravado) |
| `POST policies/{p}/from-diff` | `policy.manage` | candidatos (nada gravado) |

### Matriz (T-04)

| Capacidade | Admin. global | Admin. org. | Operador | Leitor |
|---|---|---|---|---|
| `policy.manage` (todas as rotas acima) | A* | A | — | — |

Simulação revela quais ativos violam (inventário + estado): por isso `policy.manage` e não `policy.read`.

### Auditoria

`policy.simulated` (política, origem, contagens agregadas), `policy.reference_imported`, `policy.diff_generated` (identificadores e contagem de candidatos e de `skipped_sensitive`; **nunca** o texto).

### Invariantes de segurança

1. Efeito nulo comprovado por teste (tabelas canônicas, outbox, soquetes).
2. Mesma função de avaliação que a produção: um teste executa a mesma entrada pelos dois caminhos e exige resultado idêntico (impede divergência "simulou ok, publicou diferente"). O orçamento é de **trabalho**, não de relógio (T3): o mesmo ativo estoura nos dois ou em nenhum; só o watchdog do worker usa tempo e ele não grava resultado.
3. Candidatos sem segredo: fixture com senha plantada (linha, bloco e diff) não aparece em candidato, resposta nem tabela.
4. Isolamento: simulação de outra organização não é legível nem por `id` (RLS e `404`).
5. Expiração e cancelamento não deixam acertos órfãos.

### Provas exigidas

`tests/policy_simulation.rs`: contagens corretas por regra e `outcome` (com os cinco valores presentes), `insufficient_data` à vista; sem efeito (hash + soquete); concorrência (3.ª simulação `429`; controle positivo com a anterior concluída); cancelamento entre lotes; expiração; truncamento com contagem exata; candidato descartado por segredo (controle positivo: linha comum entra); volátil descartada; ativo/versão alheios `404`; matriz. **Mutações:** simulação gravando `compliance_*`; varredura de segredo desligada; segunda implementação de avaliação (divergência); teto de acertos; acesso a `policy.read`.

### Riscos

Simulação de escopo muito grande ocupa o worker: limitada pelos mesmos semáforos de T3 (a simulação cede a vez à avaliação de produção); candidatos de importação só refletem o estado de **um** ativo (não provam que é o padrão certo), por isso nascem desmarcados.

## Implementação e prova (04-T4, Pleno)

Estado: implementado e provado contra o banco descartável (resultados abaixo). **A revisão do Sênior (RLS, rotinas `SECURITY DEFINER`, parser/varredura de entrada, isolamento) ainda não foi feita.** Nada aqui toca a WEB (04-T13), os alertas (04-T8) nem a correção (04-T5).

### O que entrou, por arquivo

| Arquivo | Conteúdo |
|---|---|
| `Tarantula-SERVER/migrations/0220_policy_simulation.sql` | `policy_simulations` e `policy_simulation_hits` (RLS `FORCE`, leitura só de administrador da organização, runtime só `SELECT`, gatilhos que congelam identidade/estado final e proíbem reescrever acerto, `expires_at` = +1 h imutável); rotinas `SECURITY DEFINER` com `search_path` fixo e `REVOKE … FROM PUBLIC`: `create`/`cancel` (pessoa, exigem administrador e organização ativa) e `open`/`claim`/`scope_assets`/`renew`/`progress`/`finish`/`expired`/`delete` (sistema: recusam contexto com usuário, `42501`; escritoras travadas pela tentativa que tomou a simulação, `PTS04`). Códigos próprios `PTS01..PTS04` (outra trilha pode usar `PTA47+`). |
| `Tarantula-SERVER/src/policy_simulation.rs` | Worker (`process`, `tick`, `run_worker`, `purge_expired`), contadores exatos, evidência de acerto (≤ 5 linhas), `parse_tolerant` e as funções **puras** `from_reference` / `from_diff`. |
| `Tarantula-SERVER/src/policy_simulation_api.rs` | As 6 rotas. |
| `Tarantula-SERVER/src/evaluation.rs` (**toque compartilhado**) | Extraído de `compute_pair` o `pub compute_for(tx, backend, org, ativo, política, revisão, &Compiled, instante)`: o motor sobre um documento que o chamador segura (rascunho ou revisão `n`). `compute_pair` o chama; comportamento idêntico (suítes de avaliação verdes). `BATCH_SLOTS` passou a `pub(crate)`. Não há segunda implementação de avaliação. |
| `lib.rs`, `http.rs`, `audit_read.rs` (5 chaves: `from_version`, `simulation_id`, `skipped_sensitive`, `source`, `to_version`), `protocol/admin.openapi.yaml` (6 operações + 9 esquemas, lint 0), `tests/authorization_matrix.rs` (4 rotas), `tests/fixtures/migrations.sha256` | Toques mínimos e aditivos, em blocos próprios (paths antes de `…/exceptions`, esquemas antes de `ComplianceOutcome`). Capacidade nova: nenhuma (`policy.manage`). |
| `tests/policy_simulation.rs` | 30 testes (9 puros, 1 medição `ignored`, 20 de banco). |

### Decisões que o contrato deixava em aberto (o Gerente confirma; as numéricas são provisórias)

1. **A API só pede; um worker executa** (como T3). O estado público é `running → completed|failed|cancelled`; "na fila" e "em andamento" são ambos `running` (a posse é o `claimed_until`). **O worker não está ligado em `main.rs`** (integração do Gerente, junto com o de avaliação): sem ele a simulação fica `running` até expirar (1 h) e ocupa o limite.
2. **Acerto** = par (regra, ativo) com `violation`, `insufficient_data` ou `error`; `compliant` e `not_applicable` só entram nos contadores. O teto de 5 000 vale por regra; `truncated` = `kept < affected`; a contagem total é exata. O teto é também conferido no banco (`22023`).
3. **Evidência do acerto**: a da engine, cortada em 5 linhas (o excedente vai para `omitted`) e em ≤ 4 000 bytes medidos como o `CHECK`. A varredura de segredos é a da engine (linha suspeita vira `[redacted:suspected_secret]`).
4. **Documento simulado = cópia** tirada ao pedir (o rascunho pode mudar depois); escopo idem. As exceções vigentes da política **valem** na simulação (mesmo motor).
5. **`parse_errors`**: o documento que não passa no parser inteiro **falha a simulação** (`failed`, `document_invalid`, ponteiro `""`); se o defeito é de regra (`policy::parse` aponta o índice), só aquelas regras são reportadas (`/rules/N` + código) e as demais são avaliadas. **Referências** (sites, modelos, ações de correção) **não** são reconferidas: avaliar não as usa e a publicação as confere (lacuna: a simulação não avisa que a publicação seria recusada por elas).
6. **Auditoria**: `policy.simulated` é gravada **ao pedir** (identificadores, origem, nº da revisão), não ao terminar: as contagens agregadas ficam só na linha da simulação (1 h), não no audit. Acrescentei `policy.simulation_cancelled` e `policy.simulation_read` (leitura do Administrador global sem vínculo, DEC-105). `reference_imported` e `diff_generated` levam identificadores, `count` e `skipped_sensitive`; nunca texto.
7. **Candidatos**: cada linha é `match: exact`; o `open` de `block_present` **é um regex pelo esquema** do documento, então é o cabeçalho com **todo** metacaractere escapado e âncoras (`^\s*…\s*$`), nunca texto do equipamento interpretado. Linhas e blocos passam por (a) varredura da **linha crua** e (b) o parser do rascunho + `scan_secrets` do documento (a camada (b) não vê um segredo com metacaractere dentro do `open` escapado; só a (a) o pega: teste próprio). Bloco com linha suspeita sai inteiro; `skipped_sensitive` conta linhas suspeitas. Campo extra `skipped_invalid` (linha longa demais ou que o documento recusa). Ids `l001_<palavra>` / `b002_<palavra>` / `a…` / `r…` (palavra reduzida a `a-z0-9_`). Os voláteis vêm do modelo da versão (do `to_version` na geração por diferença).
8. **`410 version_gone`** é definido aqui (versão cujo artefato sanitizado não está mais `committed`): o contrato cita "como no diff", mas o diff do SERVER não tem `410`. Ativo sem versão: `422 no_version`. Texto > 4 MiB: `413`. Geração por diferença acima de 2 MiB/50 000 linhas: `413 diff_input_too_large`; estouro de tempo (2 s): `422 diff_budget_exceeded`.
9. **Cancelar** não pede `Idempotency-Key` (idempotente por natureza: cancelar uma cancelada devolve o mesmo; final que não é cancelada: `409 simulation_final`); simulação sem dono é cancelada na hora, com dono para entre lotes. O Administrador global pode cancelar em organização suspensa (só reduz). Criar/importar/gerar em organização suspensa: `403`.
10. **`import-reference`/`from-diff` exigem `policy.manage` e `artifact.read`**, abrem o artefato pelo mesmo guard da rota de conteúdo (hash e tamanho verificados) e só leem a representação **sanitizada**.
11. **Semáforo**: a simulação toma uma vaga de `BATCH_SLOTS` por lote, **na mesma fila** da avaliação de produção; não "cede a vez" estritamente (dívida).
12. O instante de avaliação é lido uma vez por lote (`central_micros`); o orçamento é o de trabalho do núcleo (sem relógio); a simulação não tem watchdog (não grava nada que um ativo lento possa corromper).

### Rotas (fonte: `protocol/admin.openapi.yaml`)

`POST policies/{p}/simulate` (`202`, `Idempotency-Key`), `GET …/simulations/{id}`, `GET …/simulations/{id}/affected` (cursor; filtros `rule`, `outcome`), `POST …/simulations/{id}/cancel`, `POST policies/{p}/import-reference`, `POST policies/{p}/from-diff`. Todas `policy.manage`. A resposta de uma simulação traz `source_revision` (não `revision`, para não pedir `If-Match`).

### Prova (executado em 11/11/2026, banco descartável do `tools/verificar.py`, `CARGO_TARGET_DIR=C:/tarantula-target-e3b`, `TARANTULA_TEST_REQUIRE_DB=1`)

Saída literal das últimas linhas:

- `python -X utf8 tools/verificar.py run --suites policy_simulation,authorization_matrix,audit_read,migrations_checksums,contract,rls,evaluation,evaluation_api,evaluation_guards,evaluation_review,evaluation_runs,policies` (antes da última edição de teste e de migração): `RESUMO: VERDE | passou 125, falhou 0, ignorado 0 | puladas 0 em 0 suíte(s) | impedidas 0 | 118s`.
- `python -X utf8 tools/verificar.py run --suites policy_simulation,migrations_checksums` (depois da última migração): `RESUMO: VERDE | passou 37, falhou 0, ignorado 0 | puladas 0 em 0 suíte(s) | impedidas 0 | 107s`.
- `python -X utf8 Tarantula-SERVER/tools/openapi_lint.py`: `108 caminhos, 156 operações, 20 regras; Resumo: 0 violação(ões)`.
- **Desempenho medido** (`measure_a_reference_of_four_mebibytes_of_distinct_words`, `--ignored`, perfil `dev`): `perf: 184020 lines, 4194260 bytes, 200 candidates, 183820 omitted, 1.3867611s`. (Antes de trocar a busca linear de grupos por um mapa isso era quadrático no número de palavras distintas.) **Não medido:** simulação com milhares de ativos; escrita de 5 000 acertos × 200 regras; purga de 1 M de acertos.
- `python -X utf8 tools/verificar.py run --afetados` (fmt, clippy `-D warnings`, `server/lib`, 63 suítes compartilhadas do SERVER, dedicadas, `agent`; depois de todas as edições): `RESUMO: VERDE COM RESSALVAS | passou 1160, falhou 0, ignorado 1 | puladas 2 em 2 suíte(s) | impedidas 0 | 766s` (puladas: `server/lib` `TARANTULA_TEST_SMALL_VOLUME` e `agent/schedule_e2e`, de outras áreas). Os bancos foram os do `verificar.py` (prefixos `tarantula_vfy_`/`tarantula_test_`; o script não aceita o prefixo `tarantula_sim_`).

O que a suíte prova (cada recusa com controle positivo no mesmo cenário):

| Caso | Onde |
|---|---|
| Contagens exatas por regra e pelos 5 `outcome` (todos presentes; `insufficient_data` à vista), lista de afetados (filtros, cursor, `400`), evidência com a linha e o número, "já cobertos por outra política" (1 de 2) | `a_simulation_counts_every_rule_by_the_five_outcomes_and_lists_who_is_affected` |
| **Efeito nulo**: resumo (md5) de 12 tabelas (resultados, estado, mudanças, diário, corridas, outbox, inbox, jobs, políticas, revisões, estado, exceções) igual antes/depois, simulando rascunho **e** revisão publicada; só 2 linhas de auditoria `policy.simulated`; 1 leitura de artefato por ativo e simulação; controle: a avaliação de produção muda o resumo | `a_simulation_changes_nothing_the_product_keeps` |
| **Mesma entrada, mesmo resultado**: acertos da simulação == `compliance_results` gravados pela produção (resultado, motivo, evidência) e contagens == `compute_pair` | `the_same_input_gives_the_same_result_in_the_simulation_and_in_production` |
| Concorrência: 2 por organização, 1 por política (`429 simulation_busy`), repetição da mesma chave devolve a mesma simulação sem contar, outro corpo `409`, outra organização livre, terminar/cancelar libera | `at_most_two_simulations_per_organization_and_one_per_policy` |
| Origem: sem rascunho/sem revisão `404`, origem malformada `400`; controle: a revisão publicada é simulada | `only_a_draft_that_exists_or_a_published_revision_can_be_simulated` |
| Cancelamento entre lotes (5 ativos, lotes de 2: 4 avaliados, nenhum acerto do 5.º) e controle sem cancelamento (5); cancelar por API é idempotente, simulação cancelada não roda, final `409` | `a_cancellation_is_honored_between_batches…`, `cancelling_by_the_api_is_idempotent…` |
| Teto: contagem exata (3) com 2 acertos guardados e `truncated`; controle sem teto; o **banco** recusa o 5 001.º acerto (5 000 aceitos antes) | `past_the_ceiling_of_hits…`, `the_database_refuses_more_than_five_thousand_hits…` |
| Expiração: simulação vencida não é legível (`404`) nem tomada pelo worker (mesmo `running`); a purga remove vencidas **item a item** (uma que falha por gatilho não impede as outras; controle: removida depois sem o gatilho) e leva os acertos; uma viva nunca é purgada | `an_expired_simulation_is_gone_with_its_hits…` |
| Regra que não passa no parser: reportada com `/rules/1`, as outras contadas; documento inteiro inválido: `failed`/`document_invalid` | `a_rule_that_does_not_parse…`, `a_rule_that_does_not_parse_fails_alone…` (puro) |
| Papéis: operador e leitor `403` em todas as rotas (têm `policy.read` e `artifact.read`), sem sessão `401`, administrador e global entram; administrador de outra organização `404` pelas duas rotas; RLS: outra organização, contexto alheio, operador e leitor veem 0 linhas (controle: o administrador vê as suas) | `a_simulation_is_for_administrators…`, `candidates_need_policy_manage…` |
| Auditoria de leitura do global sem vínculo (membro não) | `the_global_administrator_without_a_membership_is_audited…` |
| Banco: runtime sem `INSERT/UPDATE/DELETE/TRUNCATE`; o dono não renova `expires_at`; sessão de pessoa não chama as rotinas do worker; tentativa velha recusada (`PTS04`) em renew/finish/scope e a certa aceita; final é final; worker que perde a posse para sem finalizar e sem escrever | `the_tables_are_written_only_by_the_routines…`, `a_worker_whose_lease_was_taken_over…` |
| Candidatos (puros): blocos/linhas/agrupamento, `selected:false`, `exact`, sem `remediation`/`auto`, ids únicos, todo candidato passa no parser; segredo (linha e bloco com segredo no corpo e no cabeçalho com metacaractere) e volátil descartados e contados, controle: linhas comuns entram; cabeçalho escapado casa só a linha; teto de 200 e `omitted`; cabeçalho volátil leva o bloco; padrão ruim do modelo falha fechado; diferença: adicionadas/removidas, segredo e volátil; linha escapada pela comparação não é candidata | `crates` em `tests/policy_simulation.rs` (9 testes sem banco) |
| Candidatos (API): importação da versão corrente e da nomeada iguais, nada gravado (resumo igual), auditoria sem texto; ativo/versão alheios `404`, sem versão `422`, id ruim `400`, artefato purgado `410`; geração por diferença | `a_reference_is_imported…`, `a_version_whose_sanitized_artifact_was_purged_is_gone`, `candidates_from_a_difference…` |
| **Segredo plantado** numa configuração simulada não aparece em resposta, tabela nem auditoria; controle: a mesma varredura o **acha** quando plantado numa linha de acerto | `a_secret_planted_in_a_simulated_configuration…` |
| Matriz T-04: `simulate`, `GET`, `affected`, `cancel` × 7 papéis × 6 condições | `authorization_matrix.rs` (`ENDPOINTS`); import/from-diff por papel em `policy_simulation.rs` (precisam de artefato) |

### Mutações (8; uma proteção por vez, `--suites policy_simulation`, restauração conferida por sha256 do arquivo)

| # | Mutação | Resultado |
|---|---|---|
| 1 | teto de acertos por regra removido (worker) | morta (`past_the_ceiling_of_hits…`) |
| 2 | varredura da linha crua dos candidatos desligada | morta (`a_secret_in_the_header_of_a_block…`; a camada do parser sozinha não pega o cabeçalho com metacaractere: **sobrevivia na 1.ª versão dos testes**, virou teste) |
| 3 | cabeçalho do bloco sem escape | morta (`the_header_of_a_block_is_escaped…`) |
| 4 | limite por organização 2 → 3 (migração) | morta (`at_most_two_simulations…`) |
| 5 | RLS de leitura `USING (true)` (migração) | morta (`a_simulation_is_for_administrators…`) |
| 6 | `policy.read` basta no guard da API | morta (2 testes) |
| 7 | contagem divergente (violação contada como conforme) | morta (5 testes, incluindo "mesma entrada") |
| 8 | simulação grava `compliance_*` (chama `evaluate_pair` e confirma) | morta (`a_simulation_changes_nothing…`, no resumo das tabelas; reexecutada depois de reordenar o teste para o resumo vir antes da contagem de leituras) |

Sem mutação própria (cobertos por teste com controle): fencing por tentativa (3 rotinas), expiração item a item, gatilhos de imutabilidade, cancelamento entre lotes, extração de `compute_for`.

### Executado, não executado, impedido

Executado: o acima. **Não executado:** o worker ligado a `main.rs` e rodando contra o `tick` de produção (o `tick` não é exercitado pelos testes, só `process`/`purge_expired`); dois processos disputando a mesma simulação (a posse é testada por SQL e por gancho de leitura no mesmo processo); 10 000 ativos; NATS (não usado); injeção de conector que falha o teste (**não aplicável**: o motor só toca o banco e o backend de artefatos, e a prova de efeito nulo é o resumo das tabelas e a contagem de leituras); a tela WEB (04-T13). **Impedido:** nada.

### Não provado e dívidas

- **Worker não ligado** (decisão 1) e **sem rodízio estrito com a avaliação** (decisão 11).
- Se nenhum worker roda, simulações ficam `running` até vencer e **bloqueiam o limite** por até 1 h.
- A auditoria `policy.simulated` não leva as contagens agregadas (decisão 6).
- A simulação não avisa de referências inválidas (decisão 5).
- Um lote pode produzir até 200 ativos × 200 regras = 40 000 acertos numa só chamada de `progress` (dezenas de MiB de JSON); a conferência do teto no banco varre até 5 000 linhas por regra tocada a cada lote. Sem medição.
- "Já cobertos por outra política" lê os escopos das outras políticas uma vez por página, mas avalia cada ativo contra todos; sem medição em 10 000 ativos.
- A varredura de segredos é `git_export::scan` (melhor esforço, por linha), como em T2/T3; um segredo que a heurística não conhece vira candidato (o usuário revê, e a publicação varre de novo os valores literais, não os padrões).
- Os candidatos refletem o estado de **um** ativo (não provam que é o padrão certo); por isso nascem desmarcados.
- O número de linha de um candidato de diferença é o do texto **filtrado** (sem as linhas voláteis).
- Perguntas 4 (política em vários escopos: só "cobertos por outra" informativo) e 15/16 seguem como estavam.
