> Parte do [CONTRATO-OND-04](../CONTRATO-OND-04.md) (índice, matriz de permissões, regras transversais e perguntas abertas). Um arquivo por tarefa: trilhas paralelas editam arquivos diferentes. **Rascunho (04-T1), corrigido após a revisão do Sênior. Implementado em 04-T3 (Pleno): ver [Implementação e prova](#implementação-e-prova-04-t3-pleno); o texto acima segue sendo o contrato e o que a implementação decidiu diferente está lá.**

## Motor de avaliação e resultados (04-T3)

Fontes: ARQUITETURA ("Todo resultado precisa diferenciar aprovação, violação, não aplicável e dados insuficientes/erro. Ausência de dado não equivale a conformidade… horário de avaliação explícito"), DEC-015/105/129, 03-T11/T12 (versões, fatos, representação sanitizada), 03-T2 (outbox/inbox). Código novo: `Tarantula-SERVER/crates/contracts/src/evaluation.rs` (núcleo **puro**, sem banco, sem relógio), `src/evaluation.rs` (leitura das entradas, consumidor, lotes, worker), `src/evaluation_api.rs`, migração `0210_compliance.sql`, `tests/evaluation*.rs`. A função pura `evaluate(compiled, entrada, evaluated_at, is_secret) -> Vec<RuleResult>` é **a mesma** usada pela simulação (T4): proibido ter duas implementações.

### Entrada e determinismo

Por (ativo, política, revisão): a representação **sanitizada normalizada** da versão corrente (`asset_configuration_state.current_version_id`, `0150_config_ingest.sql:30`; nunca a bruta nem a normalizada bruta, P-14: evidência nunca carrega o que a redação do modelo não escondeu), os `asset_facts` com `observed_at`, as exceções vigentes e o instante `evaluated_at` **passado como argumento** (regras temporais reproduzíveis; nada lê `now()` dentro do motor). Mesma entrada ⇒ mesma saída byte a byte (teste de propriedade: 2 execuções e permutação da ordem das regras). **Idade do dado:** o instante de referência de uma coleta é o **mínimo** entre o `observed_at` do AGENT e o instante central de recebimento (um relógio adiantado não rejuvenesce o dado; DEC-036), e a idade da **configuração** vem de `asset_configuration_state.last_collected_at` (`0150:35`: última coleta **bem-sucedida**, com ou sem conteúdo novo), **não** do evento `config.version_created`, que só sai com conteúdo novo (`config_ingest.rs:620-633`): sem isso uma configuração estável vira `stale` depois de `max_data_age_seconds` (7 d) mesmo coletada a cada hora. A idade de um fato usa o mesmo mínimo sobre o `observed_at` do fato.

Regex só por `device_model::pattern` (tempo linear). Orçamento por avaliação (provisório, código fixo; estouro vira `error` com código, nunca `compliant`) **determinístico, sem relógio**: entrada ≤ 16 MiB e ≤ 400 000 linhas, **trabalho ≤ 64 000 000 unidades** (soma de linhas varridas × regex executadas por regra, contadas pelo próprio motor; 400 000 linhas × 128 regex ≈ 51 milhões, valor a **medir**), ≤ 20 evidências por regra, cada linha de evidência truncada em 256 caracteres. O núcleo não lê relógio (linha acima) e produz o mesmo resultado na simulação (T4) e na produção; um limite em segundos tornaria o resultado dependente da máquina. O relógio existe só como **watchdog do worker** (provisório 30 s por ativo): ao estourar, o worker **aborta a tarefa sem gravar resultado algum** (nem `error`), conta o ativo em `evaluation_runs` como `watchdog_aborted` e a tarefa volta à fila (no máximo 3 vezes, depois fica visível no lote como erro); o estado corrente anterior permanece.

### Resultados canônicos

| Valor (`outcome`) | Quando | Nota |
|---|---|---|
| `compliant` | regra aplicável, dados válidos, condição satisfeita | nunca por ausência de dado |
| `violation` | aplicável, dados válidos, condição **não** satisfeita | leva `severity` e evidência |
| `not_applicable` | `when` falso; ou exceção vigente (`reason = excepted`, com id) | exceção **nunca** vira `compliant`; some das contagens de violação e da correção automática |
| `insufficient_data` | sem versão de configuração; coleta/fato mais velho que `max_data_age_seconds` (a idade conta do `observed_at` central, DEC-036); `fact` ausente; última tentativa falhou e a versão é velha demais; modelo do ativo sem o fluxo/fato necessário; configuração sanitizada **vazia** para regra que só "passa" por falta de linha (`lines_absent`, `block_absent`, `count` com `max`: `empty_configuration`); `present`/`absent` sem coleta fresca | **≠ `compliant`**; `reason` em código (`no_version`, `stale`, `fact_missing`, `empty_configuration`…) |
| `error` | regex que não compila, tipo de fato inesperado, estouro de orçamento, falha interna | alerta só se persistir (T8: `evaluation_error`); código estável, sem texto de driver |

Severidade do resultado = da regra, senão a padrão da política. `violation` e `error` guardam `evidence`: `[{line_no, text}]` (≤ 20, só da representação sanitizada) e `explanation` em **código + parâmetros** (`line_missing{pattern_id}`, `count_out_of_range{found,min,max}`…), nunca texto livre construído de conteúdo de equipamento.

### Impressão digital determinística

`fingerprint = SHA-256( "tarantula/compliance-result/v1" ‖ org ‖ ativo ‖ política ‖ revisão ‖ regra ‖ id da versão (ou, para regra de fato, os fatos usados: lista ordenada de nome:SHA-256 do VALOR canônico; `present`/`absent` entram só pelo nome) ‖ outcome ‖ SHA-256(evidência canônica) )` com prefixo de tamanho em cada campo (como `occurrence_id`, 03-T14). **Não entram `evaluated_at` nem `observed_at` do fato** (decidido na revisão do Sênior: com `observed_at`, cada coleta repetida do mesmo valor gravava uma mudança; a idade do dado já entra pelo `outcome`, `stale`/`compliant`). **Quando grava mudança:** sob trava da linha corrente (`compliance_results … FOR UPDATE`), grava em `compliance_changes` **sempre que a impressão digital nova difere da impressão digital CORRENTE** de `compliance_results` do mesmo (ativo, política, regra), e atualiza o corrente. Reavaliar com as mesmas entradas dá a mesma impressão digital, igual à corrente, e **não cria** registro nem reescreve o corrente. **Não há `UNIQUE` global por impressão digital** (um `ON CONFLICT DO NOTHING` por impressão digital suprimiria a retransição: `violation` fp2 → `not_applicable` por exceção → exceção vence → `violation` com a mesma versão e a mesma evidência, fp2 de novo: a segunda `violation` não seria gravada e `critical_violation` não reabriria). Idempotência de reentrega do evento: o mesmo evento reprocessado produz a impressão digital já corrente e nada muda.

### Dados (migração 0210)

| Tabela | Conteúdo | Escrita |
|---|---|---|
| `compliance_results` | **estado corrente** por (organização, ativo, política, regra): `outcome`, `severity`, `reason`, `fingerprint`, `evidence` (jsonb ≤ 4 KiB), `policy_revision`, `config_version_id`, `since` (início do estado atual). **Sem `last_evaluated_at` por linha**: a linha só é escrita quando a impressão digital muda | só rotina `compliance_record` (`SECURITY DEFINER`) |
| `compliance_asset_state` | por (organização, ativo, **política**): `policy_revision`, `last_evaluated_at`, `last_outcome_counts` | rotina; **um** `UPDATE` por (ativo, política) avaliado, não por regra |
| `compliance_changes` | trilha **imutável** das mudanças de estado (de→para, impressão digital, revisão, versão, `at`); alimenta "divergências recentes", alertas e tendência | só rotina; gatilho congela |
| `compliance_daily` | agregado por (organização, dia UTC, política, severidade, outcome): contagens | rotina diária; imutável depois do dia |
| `evaluation_runs` | lote: gatilho (`ingest\|publish\|schedule\|exception_expiry`), política/revisão, ativos previstos/avaliados/com erro, `started_at/finished_at`, `cancel_requested` | rotinas |

Todas com `organization_id`, FKs compostas, RLS `FORCE`, `PTA20`; o runtime só `SELECT`. Retenção (provisória, Pergunta 15): `compliance_changes` e `compliance_daily` 365 d; o corrente vive enquanto o ativo/política existirem; ativo excluído (03-T16/P-11) leva o corrente, não a trilha dentro do prazo. Purga item a item (LIÇÕES 8).

### Gatilhos de avaliação (todos idempotentes)

1. **Após cada ingestão com conteúdo novo ou com falha:** consumidor do evento `config.version_created` (e `config.collection_failed` para `insufficient_data`) emitido pela ingestão (03-T12, `config_ingest.rs`) via inbox; avalia as políticas ativas cujo escopo contém o ativo. Sem acoplar a transação de ingestão. **Coleta bem-sucedida sem conteúdo novo não emite evento** (`config_ingest.rs:620-633`); a passagem do tempo (idade do dado) é pega pela avaliação por agenda (item 3), que lê `last_collected_at`.
2. **Ao publicar:** a publicação (T2) enfileira `policy.published`; o consumidor avalia o escopo **em lotes de 200 ativos**, retomável (`evaluation_runs`), cancelável entre lotes; a revisão anterior deixa de ser avaliada.
3. **Por agenda:** tipo `policy_evaluation` (T12) segundo `frequency_seconds` da política.
4. **Fim de exceção:** varredura do agendador reavalia o par (ativo, regra) no instante `valid_until`.
5. Mudança de etiqueta/site do ativo (entra/sai de escopo) é pega só na próxima avaliação por agenda — limitação v1, documentada.

Consumidor: no máximo 4 lotes simultâneos por instalação (semáforo), cada ativo em transação própria (lote que para por um item ruim é erro; LIÇÕES 8), compilação das regex uma vez por (revisão, worker).

**Orçamento de desempenho — hipótese, não capacidade:** reavaliação completa de 10 000 ativos × 60 regras em ≤ 15 min com 4 lotes e ≤ 256 MiB. Gravar `last_evaluated_at` **por linha de resultado** significaria ≈ 2 000 `UPDATE`/s (10 000 × 60 regras a cada 300 s) só de carimbo; por isso o carimbo é por (ativo, política) em `compliance_asset_state` (≈ 33 `UPDATE`/s com uma política por ativo) e `evaluation_runs` guarda o total do lote. O custo real de escrita (e a contenção de `compliance_changes` com *flapping*) é **medido** no gerador sintético. A tarefa **mede** (gerador de ativos sintéticos, laboratório) e registra o número real no arquivo antes de qualquer afirmação (DEC-015).

### API (sob `/api/v1/organizations/{o}/`)

| Rota | Capacidade | Efeito |
|---|---|---|
| `GET assets/{a}/compliance` | `policy.read` (+ ativo da organização, senão `404`) | resultados correntes do ativo por política/regra, com evidência sanitizada; `?policy=` |
| `GET policies/{p}/results` | `policy.read` | resultados da revisão corrente, por regra e ativo (cursor; filtros `outcome`, `severity`, `site`, `rule`) |
| `GET compliance/summary` | `policy.read` | contagens por `outcome`/severidade/política/site; percentual **só** sobre `compliant / (compliant+violation)` e `insufficient_data` mostrado à parte (nunca esconde dado ausente); `?site=&policy=&days=` com a tendência de `compliance_daily` |
| `GET compliance/changes` | `policy.read` | divergências recentes (cursor) |

Sem rota de escrita (reavaliar = agenda `ScheduleManage`, T12). Leitor vê resultados e evidência **sanitizada** (mesma sensibilidade de `artifact.read`).

### Matriz (T-04)

| Capacidade | Admin. global | Admin. org. | Operador | Leitor |
|---|---|---|---|---|
| `policy.read` | A | A | A | A |

### Auditoria

Leituras de membro não são auditadas (DEC-105); Administrador global sem vínculo: `compliance.read|summary_read`. Do sistema: `evaluation.run_started|finished|cancelled` (contagens), erros do motor com código.

### Invariantes de segurança

1. Evidência vem só da representação sanitizada e passa pela varredura de segredos antes de gravar; se suspeita ⇒ a linha é trocada por `[redacted:suspected_secret]`, a contagem sobe e o resultado fica `violation`/`error` (nunca vaza). Prova: planta senha na fixture, varre todas as tabelas e respostas.
2. Isolamento: lote, consumidor e rotinas só enxergam a organização do contexto; um evento com organização do subject divergente do payload é recusado (como em `bus`).
3. Falha fechada: versão corrompida/hash divergente ⇒ `error`, nunca `compliant`.
4. Resultado não é autorização: nenhuma tabela daqui concede nada; a correção (T5) relê e recalcula tudo sob trava.
5. Entrada hostil: configuração com 1 linha de 10 MB, 400 001 linhas, regex patológica (`(a+)+$`) sobre entrada adversária: dentro do orçamento, sem travar o worker.

### Provas exigidas

`tests/evaluation.rs`: cada tipo de regra × cada outcome com controle positivo; `insufficient_data` ≠ `compliant` (sem versão, velha, fato ausente); **configuração estável coletada com sucesso a cada hora por 8 dias continua `compliant` (idade por `last_collected_at`, não por `version_created`)**; `observed_at` futuro não rejuvenesce (usa o mínimo com o recebimento); **retransição `violation` → exceção → `violation` com a mesma versão e a mesma evidência grava a segunda `violation` e reabre `critical_violation`**; orçamento de trabalho estourado produz o mesmo `error` na simulação e na produção, e o watchdog do worker aborta **sem gravar**; determinismo e permutação; exceção vigente × expirada (relógio injetado nos dois lados do instante); evidência sem segredo; orçamento estourado ⇒ `error`; reavaliação idêntica não duplica `compliance_changes`; consumidor idempotente (evento reentregue); lote com ativo ruim no meio; isolamento (duas organizações, mesma política/regra); orçamento de desempenho medido (registrar). **Mutações:** `ON CONFLICT DO NOTHING` por impressão digital (a retransição some); idade pela data do evento `version_created`; orçamento por relógio no núcleo; `insufficient_data` tratado como `compliant`; exceção expirada ainda valendo; fingerprint sem a revisão; evidência da representação bruta; `compliance_changes` atualizável; teto de entrada removido.

### Riscos

Avaliar só a sanitizada impede regra sobre valor de segredo (aceito: é a propriedade que mantém a evidência segura); escopo entrando/saindo por mudança de etiqueta só na próxima agenda; volume de `compliance_changes` com 10 mil ativos oscilantes (flapping) — mitigado pelo limite de ciclo (T5) e por medir antes de prometer.

## Implementação e prova (04-T3, Pleno)

Estado: implementado e provado contra o banco descartável (resultados abaixo). **A revisão do Sênior (evidência, isolamento, RLS, rotinas `SECURITY DEFINER`) ainda não foi feita.** Nada aqui toca a WEB (04-T13), a simulação (04-T4) nem a correção (04-T5).

### O que entrou, por arquivo

| Arquivo | Conteúdo |
|---|---|
| `Tarantula-SERVER/crates/contracts/src/evaluation.rs` (+ `evaluation/tests.rs`) | **O núcleo puro** (sem relógio, sem E/S, sem aleatoriedade): `Compiled` (regex compiladas uma vez), `evaluate(compiled, entrada, evaluated_at, is_secret)`, resultados canônicos, explicação em código + parâmetros, evidência sanitizada, impressão digital, orçamento de trabalho contado pelo motor. A simulação (T4) chama esta mesma função. `is_secret` é injetado (a varredura de segredos do SERVER) para o núcleo não depender do SERVER. |
| `Tarantula-SERVER/migrations/0210_compliance.sql` | `compliance_results`, `compliance_asset_state`, `compliance_changes`, `compliance_daily`, `evaluation_runs`; guardas (valem para o dono); RLS `FORCE`; rotinas `SECURITY DEFINER` com `search_path` fixo e `REVOKE … FROM PUBLIC`; gatilho em `policy_state` que cria a corrida na publicação. |
| `Tarantula-SERVER/src/evaluation.rs` | Leitura das entradas (versão corrente, artefato sanitizado verificado por hash e tamanho, fatos, exceções), cache de regex por `document_sha256`, `evaluate_pair`/`evaluate_asset`, `EvaluationConsumer` (inbox), `process_run`, `request_run`, `sweep_expired_exceptions`, `rollup_closed_days`, `tick`/`run_worker`, watchdog. |
| `Tarantula-SERVER/src/evaluation_api.rs`, `protocol/admin.openapi.yaml` | As 4 rotas de leitura (`policy.read`); lint 0 violações. |
| `lib.rs`, `http.rs`, `audit_read.rs` (6 chaves), `tests/authorization_matrix.rs` (4 linhas), `tests/fixtures/migrations.sha256`, `crates/contracts/{Cargo.toml,src/lib.rs}`, `Cargo.lock` | Toques mínimos. Sem capacidade nova (`policy.read` já existe: `authorization.rs`/`roles.rs` não mudaram). `Cargo.lock` ganha só a aresta `regex` em `contracts` (mesma versão exata do `device-model`; nenhum pacote novo). |
| `tests/evaluation*.rs`, `tests/evaluation_support/` | Suítes de banco (abaixo). |

### Decisões que o contrato deixava em aberto (o Gerente confirma; as numéricas são provisórias)

1. **Disparo na publicação por gatilho de banco, não por evento `policy.published`.** A T2 só audita (não emite evento) e `policies_api.rs` é de outra trilha; um gatilho `AFTER UPDATE` em `policy_state` cria o lote `pending` **na mesma transação** da publicação (e cancela o da revisão anterior e o de uma política retirada). Vale para qualquer caminho que publique, e não depende do broker.
2. **Após ingestão: `EvaluationConsumer` sobre os eventos que `config_ingest` já emite**, sem editar `config_ingest.rs`. **Não está ligado em `main.rs`** (nenhum consumidor do inbox está hoje): é integração do Gerente, junto com `run_worker`. Os testes o provam por `outbox::apply` com a linha real da outbox, **não pelo NATS**.
3. **Sem rota "avaliar agora"** (o contrato diz: reavaliar é agenda, T12). T12 chama `request_run` (rotina `evaluation_run_create`; devolve a corrida aberta da mesma revisão em vez de duplicar).
4. **Escritoras só do sistema:** `compliance_record`, claim/progresso/fim da corrida e o agregado recusam um contexto com usuário (`42501`); o consumidor e o worker não têm usuário. Leitoras e `evaluation_run_create` só exigem o contexto da organização (`PTA20`), como `ingest_config_collection`.
5. **Semântica escolhida onde o contrato é omisso** (itens `present`/`absent` e `block_present` **substituídos** na revisão do Sênior, ver a seção dela): fato **nunca coletado** é `insufficient_data` para os operadores que leem o valor; bloco por delimitador sem fechamento é `error block_unterminated`; regex casa por `is_match` na linha (ancorar é do autor da regra); `exact` compara a linha sem espaços nas pontas. ~~`present`/`absent` testam o JSON `null`~~ e ~~`block_present` vale se **algum** bloco satisfaz~~ valem só até a migração 0211.
6. **Orçamento de trabalho:** cada execução de regex ou comparação sobre uma linha custa `1 + bytes/1024`; contado dinamicamente, na ordem do **id da regra** (a ordem do documento não muda o resultado); estourou, a regra e as seguintes que precisarem de linhas viram `error work_budget_exceeded`. Entrada ≤ 16 MiB e 400 000 linhas (`input_too_large`); um artefato maior que 16 MiB nem é lido.
7. **Evidência:** ≤ 20 linhas, cada uma por `printable(…, 256)` (controle escapado, `...` ao truncar), **JSON da evidência ≤ 4 000 bytes medido como o CHECK do banco mede** (`octet_length(evidence::text)`, o texto do `jsonb`, já com o escape de `"`/`\` e a explicação; folga de 96 bytes sobre os 4 096; revisão do Sênior, item 1); o que não coube vai para `omitted`, a linha trocada por `[redacted:suspected_secret]` conta em `redacted`. Resultado `compliant` não leva linhas, só a explicação.
8. **Impressão digital:** inclui também o `reason`; a versão da configuração só entra para regras que leem a configuração (regra de `fact` não muda quando chega versão nova); regra excepcionada não depende de dado algum.
9. **Idade:** configuração por `last_collected_at` (+ `received_at` da última coleta bem-sucedida); fato por `observed_at` (+ `received_at` da coleta de origem, se ainda existir). Nunca maior que o próprio instante da avaliação.
10. **Rotina de gravação (`compliance_record`):** o conjunto de resultados tem de ser **exatamente** as regras da revisão (`PTA42`); a revisão tem de ser a corrente (`PTA41`); o instante tem de estar na janela do relógio central (−5 min/+1 min, `PTA43`); um instante **menor** que o último carimbo do par é recusado (`PTA44`: um worker lento não sobrescreve avaliação mais nova). Regra que saiu da revisão sai do corrente e fica `removed` na trilha.
11. **Agregado diário reconstruído da trilha** (estado ao fim do dia UTC), idempotente, só de dia fechado; o resumo mostra a tendência com `time_zone: UTC`; com filtro `site` a tendência é `null` (o agregado não tem site).
12. **Divergências** (`/compliance/changes`) = mudança de resultado, ou nova evidência de um estado que falha (`violation`/`error`). `compliant` → `compliant` por versão nova entra na trilha e não na lista.
13. **Organização suspensa:** a avaliação continua (é derivada de resultados aceitos, DEC-070/071); a leitura segue a política de `0200` (membros não leem organização suspensa). A confirmar.

### Rotas (fonte: `protocol/admin.openapi.yaml`)

`GET assets/{a}/compliance`, `GET policies/{p}/results`, `GET compliance/summary`, `GET compliance/changes` (cursor opaco, padrão 50, máximo 100; filtros no OpenAPI). Auditoria: `compliance.read` / `compliance.summary_read` só para o Administrador global sem vínculo; do sistema: `evaluation.run_started|finished|cancelled` (identificadores e contagens).

### Prova (executado em 10/11/2026, banco descartável do `tools/verificar.py`, `TARANTULA_TEST_REQUIRE_DB=1`)

Saída literal dos comandos (as contagens são as do comando):

- `python -X utf8 tools/verificar.py run --suites evaluation,evaluation_runs,evaluation_api,evaluation_guards,authorization_matrix,audit_read,migrations_checksums,rls,contract` (última execução, depois da correção do teste de `evaluation_guards`): `RESUMO: VERDE | passou 57, falhou 0, ignorado 0 | puladas 0 em 0 suíte(s) | impedidas 0 | 44s`.
- `python -X utf8 tools/verificar.py run --afetados`: `RESUMO: FALHOU | passou 1743, falhou 3, ignorado 1 | puladas 4 em 4 suíte(s) | impedidas 1 | 1032s`. As 3 falhas: (a) `evaluation_guards::the_closed_day_aggregate…`, **minha**: o teste chamava o agregado com contexto de usuário, que a restrição "só o sistema escreve" (decisão 4) recusa antes da data; corrigido (o contexto do teste passou a ser o do consumidor) e reexecutado (linha acima); (b) `password_check::a_login_that_spends_the_code_during_the_remote_wait_wins…` e (c) `retention::a_deleted_asset_with_many_records_is_cleaned_in_bounded_steps`, de outras áreas: **passaram sozinhas** (`--suites retention,password_check`: `VERDE | passou 75, falhou 0, ignorado 0`). Hipótese (não provada): sensíveis à carga da execução com 61 suítes e 3 janelas de build em paralelo; como `retention` mexe em exclusão de ativo, vale o Sênior conferir que as FKs `ON DELETE CASCADE` de `0210` não interferem (a suíte passa isolada com a migração aplicada). Puladas: `TARANTULA_TEST_SMALL_VOLUME` (`server/lib`, `agent/artifacts`, `agent/storage_guard`) e `agent/schedule_e2e` (sem fuso que mude o relógio em 40 dias); impedida: `agent/collector_snmp_real` (precisa do snmpd do laboratório pela rede do Podman). Nenhuma toca esta tarefa.
- `python -X utf8 Tarantula-SERVER/tools/openapi_lint.py`: `102 caminhos, 150 operações, 20 regras; Resumo: 0 violação(ões)`. `cargo fmt --all -- --check` e `cargo clippy --offline --workspace --all-targets -- -D warnings`: limpos (o `--afetados` os rodou: `ok`).
- Núcleo: `cargo test --offline -p tarantula-contracts evaluation`: 16 testes `ok` (1 de medição `ignored`, de propósito).

O que as suítes provam (cada recusa com um controle positivo no mesmo cenário):

| Caso | Onde |
|---|---|
| Cada resultado explicado (código + parâmetros + linha com número); reavaliação idêntica não reescreve linha (`xmin` igual), não grava mudança e só move o carimbo do par | `evaluation::every_outcome_is_explained_and_the_same_inputs_change_nothing` |
| `insufficient_data` ≠ `compliant` (sem versão, sem fato, versão velha, tentativa falha sobre versão velha); **configuração estável com versão de 8 dias e coleta `unchanged` de 30 min continua `compliant`** (idade pela coleta; a de 8 dias sem coleta nova não) | `evaluation::missing_or_old_data_is_never_conformance…` |
| **Retransição**: `violation` → exceção → `violation` com a mesma versão e evidência grava as três mudanças; a 3.ª tem a impressão digital da 1.ª e parte da CORRENTE | `evaluation::a_violation_that_returns_after_an_exception_is_recorded_again` |
| Exceção vale até o instante (relógio injetado nos dois lados: +5 s vale, +30 s não), regra ausente é ignorada, a varredura reavalia o par cuja exceção acabou | `evaluation::an_exception_is_valid_until_its_instant…` |
| Artefato adulterado (hash) e acima de 16 MiB são `error`, nunca `compliant` | `evaluation::an_altered_or_oversized_artifact…` |
| **Evidência sem segredo**: linha suspeita vira `[redacted:suspected_secret]`, contada; varredura de 7 tabelas e da resposta da API acha 0, e **acha** o segredo plantado de propósito | `evaluation::the_evidence_never_carries_a_secret_anywhere` |
| Publicação cria a corrida na mesma transação; lotes de 2; retomada depois de worker morto; lease vivo respeitado; cancelamento; 3.ª tomada falha visível; auditoria; revisão nova e retirada cancelam as corridas antigas | `evaluation_runs::publishing_makes_a_run…`, `…a_newer_revision_and_a_retirement…` |
| Ativo ruim no meio (apagado durante a avaliação) conta erro e o resto segue; **watchdog** (150 ms, 3 tentativas) não grava nada e não reescreve o corrente | `evaluation_runs::a_bad_asset_and_a_slow_one…` |
| Escopo: `all`, tags (OU), tag E site, modelo; nunca outra organização nem ativo apagado | `evaluation_runs::the_scope_follows_the_document…` |
| Consumidor: idempotente (mesma mensagem `Duplicate`; outra chave com o mesmo conteúdo não muda a trilha), ignora outros tipos, payload sem ativo recusado, evento da outra organização não avalia nada | `evaluation_runs::the_consumer_evaluates_after_an_ingestion_once…` |
| API: membros leem o mesmo; Administrador global sem vínculo auditado (`compliance.read`), membro não; sem sessão `401`; sem hash nenhum; cursor; `404` de ativo/política alheios; filtros e `400`; porcentagem só sobre `compliant/(compliant+violation)`, `insufficient_data` ao lado, `null` sem decididos; divergências sem o `compliant→compliant` | `evaluation_api::*` (6 testes) |
| Matriz T-04: 4 rotas × 7 papéis × 6 condições | `authorization_matrix.rs` (`ENDPOINTS`) |
| Isolamento: leitura/escrita cruzadas `404`; RLS (membro de B vê 3 linhas suas, 0 de A); contexto de outra organização `PTA20`; ativo alheio `PTA03` | `evaluation_api::one_organization_never_reads_or_writes_anothers_results` |
| Banco: o runtime só lê (INSERT/UPDATE/DELETE/TRUNCATE `42501` nas 5 tabelas); o dono não reescreve nem trunca trilha, agregado nem corrida final; resultado com a mesma impressão digital não é reescrito; sessão de usuário não chama as escritoras; todas as funções da área têm `search_path` fixo e nenhuma tem `EXECUTE` para PUBLIC; RLS `FORCE` nas 5; organização suspensa não é lida pelos membros | `evaluation_guards::*` |
| Escritora velha (`PTA44`), instante fora da janela (`PTA43`), revisão que deixou de ser corrente (`PTA41`), conjunto incompleto (`PTA42`), regra removida (`removed` na trilha) | `evaluation_guards::an_older_evaluation…` |
| Agregado diário reconstruído da trilha, idempotente, imutável, só dia fechado (`PTA45`), tendência no resumo | `evaluation_guards::the_closed_day_aggregate…` |
| Núcleo: cada tipo de regra × cada resultado, operadores de fato, `when`, idade nos dois lados do limite, `received_at` menor vence `observed_at` do futuro, exceção, determinismo e permutação, orçamento determinístico igual em duas execuções e com a ordem trocada, tetos de entrada, regex patológica, evidência (20 linhas, 3 072 bytes, segredo, truncamento) | `crates/contracts/src/evaluation/tests.rs` |
| Cache: mesma `document_sha256` é a mesma revisão compilada | `src/evaluation.rs` (teste de unidade) |

### Mutações (8; uma proteção por vez, suíte da área, restauração conferida por sha256)

| # | Mutação | Resultado |
|---|---|---|
| 1 | `insufficient_data` (`no_version`) devolvido como `compliant` | morta (`missing_data_is_never_compliance`) |
| 2 | impressão digital sem a revisão | morta (`the_same_input_gives_the_same_bytes…`) |
| 3 | exceção expirada ainda vale (`valid_until > 0`) | morta (`an_exception_exempts_until_its_instant…`; o teste de banco do mesmo caso não foi quebrado de propósito) |
| 4 | RLS de `compliance_results` com `USING (true)` | morta (`evaluation_api::one_organization…` e `evaluation_guards::…row_security…`) |
| 5 | `is_secret` sempre falso (evidência sem varredura) | morta (`the_evidence_never_carries_a_secret_anywhere`) |
| 6 | retransição: não grava mudança se a impressão digital já apareceu na trilha do par (o `ON CONFLICT DO NOTHING` do contrato) | morta (`a_violation_that_returns_after_an_exception…`) |
| 7 | rotas pedem `policy.manage` em vez de `policy.read` (papel) | morta (matriz: 12 de 3 948 células; `evaluation_api`: 5 testes) |
| 8 | orçamento de trabalho nunca estoura | morta (`the_work_budget_is_counted_by_the_engine…`) |

Sem mutação própria (cobertos pelos testes, não quebrados de propósito): guardas de imutabilidade da trilha/agregado/corrida e `TRUNCATE`, `PTA41`–`PTA45`, restrição "só o sistema escreve", teto de entrada, evidência da representação sanitizada (a bruta nunca é lida: o SERVER só consulta `sanitized_artifact_id`).

### Desempenho: medido, não prometido (DEC-015)

Banco descartável do `verificar.py`, perfil `dev` (sem otimização), uma máquina de desenvolvimento Windows; 60 regras (20 `lines_present`, 20 `lines_absent` por regex, 10 `count`, 10 `fact`), configuração de ~500 linhas, lotes de 200, `tests/evaluation_perf.rs` (`EVAL_PERF_ASSETS`, `EVAL_PERF_OUT`):

- **12 assets** (padrão do teste), **200 assets** (`perf: assets=200 … first_pass=13.38s (14.9 assets/s, 897 results/s, 12000 changes) second_pass=12.07s (16.6 assets/s)`) e **2 000 assets × 60 regras = 120 000 pares**: `perf: assets=2000 rules=60 pairs=120000 setup=21.7s first_pass=125.53s (15.9 assets/s, 956 results/s, 120000 changes) second_pass=121.38s (16.5 assets/s) profile=dev`.
- Leitura: o tempo é do **cálculo** (a 2.ª passada, que não grava nada além do carimbo do par, custa quase o mesmo que a 1.ª); a escrita não dominou. A 1.ª passada gravou **uma mudança por resultado** (120 000), como o contrato prevê. A taxa ficou linear de 200 a 2 000 assets. Extrapolar para 10 000 assets (≈ 630 s neste perfil) é **conta, não medição**, e o orçamento do contrato (≤ 15 min com 4 lotes, ≤ 256 MiB) **não foi medido**: a corrida é sequencial por padrão e a memória não foi medida.
- **Pior caso do orçamento de trabalho** (núcleo, `cargo test … measure_the_worst_case_the_work_budget_admits -- --ignored`): 400 000 linhas (10,7 MB) × 128 regex = 51,2 milhões de unidades (o teto é 64 milhões): **24,5 s em `dev`; 2,32 s em `release`**. No perfil `dev` esse pior caso fica perto do watchdog de 30 s; em `release` sobra folga. Os 64 milhões e os 30 s seguem **provisórios**.
- **Não medido:** 10 000 ativos; contenção de escrita com *flapping*; memória; vazão com 4 lotes em paralelo e vários processos; volume real de `compliance_changes` por mudança de configuração (cada nova versão regrava a impressão digital de todas as regras de configuração, já que a versão entra nela).

### Não provado e dívidas

- **Revisão do Sênior feita; as correções estão em [Revisão do Sênior (migração 0211)](#revisão-do-sênior-migração-0211)** (este bloco é o estado da entrega original; onde a seção nova diz outra coisa, vale a seção nova).
- **`EvaluationConsumer` e `run_worker` não estão ligados em `main.rs`** (integração do Gerente); o consumidor foi provado por `outbox::apply` e não por um NATS real.
- Sem rota "avaliar agora" (T12 chama `request_run`).
- ~~**Ativo que sai do escopo** mantém o último resultado~~ (corrigido na 0211: a varredura do fim da corrida o remove, com `removed` na trilha; até a corrida terminar o resultado antigo continua, e o resumo já exclui ativo apagado e política retirada). Ativo sem versão fica **fora** de escopo por modelo.
- **Retenção (365 d) não implementada:** os guardas impedem `DELETE`/`TRUNCATE` da trilha e do agregado; a purga item a item entra em migração própria (como a 03-T16 fez com o histórico de configuração).
- Perguntas 15 (retenção) e 16 (UTC) seguem provisórias.
- Varredura de segredo é `git_export::scan` (melhor esforço, por linha); linha longa é varrida inteira antes de truncar.
- `block_unterminated` (decisão 5) e a avaliação em organização suspensa (decisão 13) precisam de confirmação (`present`/`absent` e `block_present` foram decididos pelo Gerente na revisão: ver a seção abaixo).
- A avaliação roda no perfil que o SERVER usar em produção; os números acima são de `dev`.

## Revisão do Sênior (migração 0211)

Trilha E3b. A 0210 é imutável: toda correção está em `Tarantula-SERVER/migrations/0211_compliance_review.sql`, no núcleo (`crates/contracts/src/evaluation.rs`, `policy.rs`), em `src/evaluation.rs`, no OpenAPI e nos testes (`tests/evaluation_review.rs` novo; `evaluation_guards.rs` e `crates/contracts/src/evaluation/tests.rs` ajustados). Nomes de tabela inalterados (a trilha de alertas, A8, lê `compliance_changes` e a outbox). Decididos pelo Gerente: itens 4, 5, 6 e 10.

### O que mudou, por item

| # | Achado | Correção | Prova |
|---|---|---|---|
| 1 | A evidência estourava o CHECK (4096) com `"`/`\`: a conta usava o comprimento cru + 24, o banco mede o texto do `jsonb` | `jsonb_text_len` (mesmo critério do banco: JSON compacto + 1 espaço após cada `:` e `,`, com o escape do `serde_json`) e `fit()` tira as últimas linhas até o JSON todo (explicação incluída) caber em 4 000 bytes (folga de 96); o que sai vai para `omitted` | núcleo: `the_evidence_fits_the_check_of_the_database_whatever_the_escaping`; banco: `the_evidence_of_escaped_text_fits_the_check_of_the_database` (20 × 256 `"` e `\` pela rotina real; `octet_length(evidence::text)` do banco = `jsonb_text_len` do núcleo, ≤ 4096; `kept + omitted = 20`) |
| 2 | O consumidor era tudo-ou-nada | cada par roda sob SAVEPOINT (`evaluate_pair_guarded`): o par que falha é desfeito sozinho; se der, é gravado como `error` para TODAS as regras da revisão (`evaluate_failed`, `reason` = código do erro) e senão é contado (`unrecorded_failures()`); corrida inofensiva (`AssetNotFound`, `PolicyGone`, `Superseded`, `Newer`) é `Skipped`; só `Context`/`Lost`/conexão morta derrubam a transação. Escolhi o SAVEPOINT (menor que mover a avaliação para o worker) | `one_pair_that_fails_does_not_undo_the_other_policies_of_the_asset` (gatilho de teste recusa o resultado de uma regra: caso gravável, caso não gravável com contador, controle com o gatilho removido; a outra política do ativo mantém os resultados e a mensagem é `Processed`) |
| 3 | Resultado que sai não deixava registro; o rollup contava o último estado para sempre | gatilho `AFTER DELETE` em `compliance_results` grava `removed` (cobre cascade, regra que saiu da revisão, varredura e poda); a rotina deixou de gravar `removed`; `compliance_prune_scope` (fim da corrida de revisão corrente, lotes de 200 ativos, trava do par) apaga os pares de ativo fora do escopo, apagado ou desativado; `compliance_retired_sweep` (no `tick`, lotes de 500) apaga os de política retirada; o rollup só conta política ativa na revisão corrente | `the_purge_of_an_asset_leaves_its_results_removed_on_record`, `an_asset_that_left_the_scope_leaves_the_current_state_at_the_end_of_the_run`, `the_results_of_a_retired_policy_leave_on_record_and_the_live_one_stays`, `the_closed_day_aggregate_counts_only_active_policies_at_their_current_revision`; a regra removida da revisão segue em `evaluation_guards::an_older_evaluation…` |
| 4 | A impressão digital do fato usava `observed_at` | usa o hash SHA-256 do valor canônico dos fatos usados (`present`/`absent` entram só pelo nome); contrato atualizado | núcleo `a_fact_rule_ignores_the_configuration_version_and_follows_the_fact`; banco `a_fact_collected_again_with_the_same_value_is_no_change` (valor igual, `observed_at` novo: 0 mudanças; valor diferente: 1) |
| 5 | `block_present` aceitava "algum bloco" | padrão `all` (todos os blocos que casam com `open` satisfazem; a violação é a do primeiro bloco que falha) e `quantifier: any\|all` opcional no `policy/v1`, só em `block_present` (em `block_absent` e outros tipos: `fields_do_not_match_kind`; valor desconhecido: `invalid_value`). Toquei só `crates/contracts/src/policy.rs` e o OpenAPI (`PolicyRule`); `policies.rs` não precisou. Nenhuma trilha ativa edita esses arquivos (as ativas são L4, AGENT, e A8, `alerts*`); a forma canônica não ganha campo quando omitido, então os hashes das revisões já guardadas não mudam | núcleo `block_present_needs_every_block_that_opens_unless_any_is_chosen` (vty 0 4 com telnet + vty 5 15 limpo = violação; controles: limpo, sujo por último, `any`, sem bloco, `contains`); `policy::the_block_quantifier_is_optional_and_only_for_block_present` |
| 6 | `present`/`absent` sobre `null` | `present` = chave na última coleta fresca bem-sucedida (`AssetInput.collection`; o fato é "da última coleta" se `observed_at ≥ coleta`); `absent` = chave fora dela; sem coleta ou coleta velha: `insufficient_data` | núcleo `present_and_absent_judge_the_key_in_the_last_fresh_collection`; banco `present_and_absent_follow_the_keys_of_the_last_collection` (inclui ativo sem coleta e coleta de 8 dias) |
| 7 | A varredura de exceções vencidas ficava presa | `compliance_expired_exceptions` só devolve política ativa na revisão corrente e ativo vivo | `the_sweep_of_ended_exceptions_returns_only_pairs_it_can_still_evaluate` (quatro pares; só o vivo volta) |
| 8 | Empate do carimbo em segundos | o carimbo do par é em microssegundos (`central_micros`) e `p_evaluated_at <= carimbo` é recusado (`PTA44`); o núcleo continua recebendo segundos | `an_evaluation_that_is_not_newer_than_the_recorded_one_is_refused_to_the_microsecond` (instante = início do segundo do carimbo e instante igual ao gravado: recusados; um mais novo: aceito) |
| 9 | Corrida sem fencing e lease por lote | `attempts` é o token: `evaluation_run_progress` e `evaluation_run_finish` (assinaturas novas) e `evaluation_run_renew` recusam com `PTA46` quem não é mais o dono; o lease é renovado por ativo; o worker que perde a corrida sai com `RunOutcome::Lost` sem finalizá-la | `a_worker_whose_run_was_taken_over_can_neither_progress_nor_renew_nor_finish` (tentativa 1 recusada nas três rotinas, tentativa 2 aceita), `a_worker_that_loses_its_run_stops_and_does_not_finish_it` (tomada no meio de um ativo: não processa os seguintes, a corrida fica `running`, tentativa 2), `the_lease_of_a_run_is_renewed_after_each_asset` |
| 10 | Configuração vazia dava `compliant` | `lines_absent`, `block_absent` e `count` com `max` sobre configuração sem nenhuma linha com conteúdo: `insufficient_data`, `empty_configuration` (`lines_present`, `block_present` e `count` só com `min` seguem como antes) | núcleo `an_empty_configuration_is_no_proof_of_absence`; banco `an_empty_configuration_is_insufficient_for_the_rules_that_pass_for_lack_of_lines` |
| 11 | `compute_pair` privado | `pub async fn compute_pair(tx, backend, org, ativo, política, instante) -> Option<Computed {revision, evaluated_at_micros, compiled, results}>`: só leitura, `evaluate_pair` a usa e grava; `None` = política sem revisão corrente | `the_engine_can_be_asked_without_writing_anything` (nada gravado em 4 tabelas, mesmas impressões digitais do que `evaluate_pair` grava) |
| 12 | Sem evento e cursor por IDENTITY | evento de outbox `compliance.changed` na mesma transação, dentro de um SAVEPOINT: se enfileirar falhar, só o evento se perde (`lost_events()`), nunca a avaliação | `a_change_is_announced_in_the_outbox_and_a_failed_announcement_undoes_nothing` |

**Contrato do evento `compliance.changed` (para a T8).** Agregado `asset`, id = o ativo; `dedupe_key` = `compliance_changes:<maior id da lista>`; payload `{asset_id, policy_id, policy_revision, changes: [{id, rule_id, from, to, severity, reason}]}` em ordem de `id` (`from` nulo na primeira avaliação da regra; `to = removed` quando a regra saiu do estado corrente). Um evento por avaliação que gravou alguma mudança; reavaliar sem mudança não emite. Os `id` são os de `compliance_changes` e **não** estão em ordem de commit: a T8 lê as linhas por `id` (consulta pontual) e **não** pagina a trilha por `id`. Sem evidência no payload.

### Mutações (8; uma proteção por vez, restauração conferida por sha256 do arquivo antes e depois)

| # | Mutação | Resultado |
|---|---|---|
| 1 | `result.fit()` removido (evidência acima do CHECK) | morta (`evidence_is_bounded_…`, `the_evidence_fits_the_check_…`) |
| 2 | `observed_at` de volta na impressão digital do fato | morta (`a_fact_rule_ignores_the_configuration_version_…`) |
| 3 | `block_present` volta a "algum bloco" (`any` por padrão) | morta (`block_present_needs_every_block_…`) |
| 4 | `present`/`absent` olham qualquer fato, não só a última coleta | morta (`present_and_absent_judge_the_key_…`) |
| 5 | `empty_configuration` desligada | morta (`an_empty_configuration_is_no_proof_of_absence`) |
| 6 | carimbo `<=` volta a `<` (0211) | morta (`an_evaluation_that_is_not_newer_…`) |
| 7 | consumidor sem SAVEPOINT (chama `evaluate_pair` direto) | morta (`one_pair_that_fails_…`; o clippy também acusou código morto) |
| 8 | gatilho `removed` desligado (`WHEN (false)`, 0211) | morta (4 testes: `evaluation_review` ×3 e `evaluation_guards::an_older_evaluation…`) |

Sem mutação própria (cobertos por teste com controle, não quebrados de propósito): o token `attempts` em `finish`/`renew`/`progress` (item 9), a poda no fim da corrida e a varredura de política retirada isoladas do gatilho, os filtros da varredura de exceções (item 7), a renovação do lease por ativo, o evento da outbox. Sobreviventes: nenhum.

### Executado, não executado, impedido

Executado em 10/11/2026 (banco descartável do `tools/verificar.py`, `CARGO_TARGET_DIR=C:/tarantula-target-e3b`), saída literal da última linha de cada comando:

- `python -X utf8 tools/verificar.py run --suites evaluation,evaluation_runs,evaluation_guards,evaluation_api,evaluation_review` (as cinco suítes da área, depois da última alteração de código): `RESUMO: VERDE | passou 38, falhou 0, ignorado 0 | puladas 0 em 0 suíte(s) | impedidas 0 | 24s`.
- `python -X utf8 tools/verificar.py run --afetados` (fmt, clippy `-D warnings`, `server/lib`, 62 suítes compartilhadas do SERVER, as dedicadas, `contracts`, `agent`): `RESUMO: VERDE COM RESSALVAS | passou 1397, falhou 0, ignorado 1 | puladas 2 em 2 suíte(s) | impedidas 0 | 2475s`. As ressalvas: `server/lib x1: TARANTULA_TEST_SMALL_VOLUME is not set` e `agent/schedule_e2e x1: no zone changes its clock in the next 40 days`, nenhuma desta tarefa. Nesta execução `retention` e `password_check`, que falharam sob carga na entrega original, passaram (`server/compartilhado(62)`: `passou 700, falhou 0`); o gatilho `removed` roda também na purga de ativo (cascade) e a suíte `retention` ficou verde.
- Núcleo (`contracts/lib` do mesmo comando): `passou 59, falhou 0, ignorado 1` (a medição `ignored` é a de pior caso do orçamento, de propósito).
- `python -X utf8 Tarantula-SERVER/tools/openapi_lint.py`: `102 caminhos, 150 operações, 20 regras` e `Resumo: 0 violação(ões): ALTA=0 MÉDIA=0 BAIXA=0`.
- `migrations_checksums` (dentro do `--afetados`): verde, com a linha da `0211_compliance_review.sql` no manifesto, entre a 0210 e a 0310.

**Não executado:** o item 9 sob concorrência real de dois processos (os testes tomam a corrida por SQL e por gancho de leitura, no mesmo processo); `compliance_changes`/trilha com volume (nenhuma medição de escrita do gatilho `removed` em escala); o consumidor contra um NATS real; 10 000 ativos; a tela WEB do `quantifier`. **Impedido:** nada.

### Não provado e dívidas

- **Relógio no consumidor:** o consumidor não tem watchdog de relógio (só o orçamento de trabalho do núcleo, determinístico: o pior caso medido, 51,2 milhões de unidades, 24,5 s em `dev` e 2,3 s em `release`, por par). Vários pares por ativo somam. Dívida registrada, não tratada.
- **Dívidas só registradas (pedido do Gerente):** o watchdog não para a CPU (a tarefa de `spawn_blocking` continua depois do `timeout`; medir 64 milhões de unidades em `release`) e o `tick` é serial com `DAYS_BACK = 7`.
- **Poda e corrida:** um ativo que volta ao escopo entre a leitura e a trava da poda é podado e recriado pela próxima avaliação (a trilha mostra os dois). Entre a mudança de escopo e o fim da próxima corrida o resultado antigo continua (as agendas da T12 é que disparam as corridas).
- **Rollup:** política ativa e revisão corrente são julgadas no momento do rollup (que roda logo depois de o dia fechar), não "como estavam naquele dia": aproximação documentada na rotina. O rollup não filtra ativo apagado (a poda e o cascade o tiram pela trilha).
- **Janela da varredura de exceções:** os 500 lugares ainda podem ser ocupados por um par vivo cuja reavaliação falha sempre (agora só o par gravável vira `error`, e some da varredura; o não gravável fica). Sem rodízio.
- **Corrida × consumidor:** `Newer` durante uma corrida é contado como erro do ativo (inofensivo, mas aparece no contador); com o carimbo estrito em microssegundos isso fica mais provável que antes.
- **Volume da trilha:** o gatilho grava uma linha `removed` por resultado apagado, também na purga de ativo (a purga agora escreve na trilha); sem medição de volume.
- **Eventos perdidos** (`lost_events()`) e pares não gravados (`unrecorded_failures()`) são contadores de processo, sem exposição operacional ainda.
- A política `quantifier` não foi escrita no `04-T2-politicas.md` (arquivo de outra tarefa); está aqui e no OpenAPI. Não há tela WEB para o campo (a T13 é a dona da WEB de políticas).
- O que já constava como não provado na entrega original segue valendo (10 000 ativos, memória, vazão com vários processos, NATS real, `main.rs`).

## Fechamento (migração 0212)

Trilha E3c. As migrações 0210 e 0211 são imutáveis: tudo está em `Tarantula-SERVER/migrations/0212_compliance_followup.sql`, em `src/evaluation.rs` e em `tests/evaluation_followup.rs` (novo). Decisão do Gerente: a purga de ativo pela retenção (cascata SQL) **não** anuncia `compliance.changed`; a T8 fecha o alerta por reconciliação.

### O que mudou, por item

| # | Achado | Correção | Prova |
|---|---|---|---|
| R1 | A poda de escopo e a varredura de política retirada tiravam resultados sem avisar ninguém | `compliance_prune_scope` devolve uma linha por ativo podado (`r_asset_id`, `r_changes`) e `compliance_retired_sweep` uma por par (`r_organization_id`, `r_asset_id`, `r_policy_id`, `r_policy_revision`, `r_changes`), com as linhas `removed` que o gatilho gravou (mesmo formato de `compliance_record`; identificadas por `at = instante` da chamada e `to_outcome = 'removed'`). O Rust anuncia `compliance.changed` por par com o mesmo `announce` (SAVEPOINT próprio; falha ao enfileirar só perde o evento e soma em `lost_events()`). A varredura não tem contexto de organização: ela fixa a organização do par antes de anunciar. A revisão do evento da poda é a corrente; a da varredura é a maior entre as linhas removidas. Os retornos mudaram (`DROP` e `CREATE`, privilégios repetidos); o formato do evento não mudou | `an_asset_pruned_from_the_scope_is_announced_removed_and_the_one_that_stays_is_not`, `the_results_of_a_retired_policy_are_announced_for_each_pair_under_its_own_organization` (organização, política, revisão e regras de cada ativo; a política viva não anuncia), `a_failed_announcement_of_a_removal_undoes_neither_the_sweep_nor_its_record` |
| R2 | Erro transitório do banco virava `error` gravado e o par ficava errado até a próxima avaliação | `EvaluationError::Transient` (SQLSTATE classe 40, `55P03`, `57014`; função `is_transient`) não é gravado: `evaluate_pair_guarded` o propaga, o consumidor devolve `HandlerError("transient")` e a mensagem é reentregue (a transação cai inteira, sem linha de inbox). Falha determinística segue gravando `error` | unitário `only_the_sqlstates_that_say_try_again_are_transient`; banco `a_transient_failure_is_redelivered_and_a_deterministic_one_is_still_recorded` (gatilho que levanta `40001`: `ApplyError::Handler("transient")`, nada gravado nem para a outra política, sem inbox; controle: a mesma mensagem reentregue com o banco bom processa; controle 2: `P0001` segue em `error`/`database`) |
| R3 | A poda lia o escopo, esperava a trava do par e podava mesmo se o ativo tivesse voltado ao escopo nesse meio tempo | depois do `pg_advisory_xact_lock` a poda reconfere o escopo e pula o ativo que voltou. O teste de escopo virou uma função única, `compliance_asset_in_scope` (a lista e a reconferência usam a mesma definição; sem `EXECUTE` para ninguém) | `an_asset_that_came_back_into_the_scope_while_the_pruning_waited_for_the_lock_is_not_pruned` (determinístico: transação externa segura a trava, `pg_locks` confirma a espera, o ativo volta ao escopo, a trava é solta; o outro ativo da mesma chamada é podado: controle) |
| R6 | A varredura apagava o carimbo (`compliance_asset_state`) de **toda** política retirada de **toda** organização a cada chamada (o comentário do cabeçalho da 0211 não diz isso; a 0211 não se edita, a correção e este registro estão aqui) | só os pares do lote apagado. Não precisou de índice: a junção parte das poucas políticas retiradas e usa `compliance_results_by_policy`; o carimbo é apagado pela chave primária | o segundo teste do R1 (um carimbo de par retirado sem resultado no lote sobrevive; os dos pares varridos somem) |
| R9 | `compliance_expired_exceptions` aceitava sessão de pessoa | `current_user_id() IS NOT NULL` ⇒ `42501`, como as demais rotinas do sistema | `the_sweep_of_ended_exceptions_refuses_the_session_of_a_person` (controle: sem usuário responde) |
| R8 | O instante do gatilho `removed` vinha de uma GUC sem limite | o gatilho só honra `tarantula.compliance_at` se for um timestamp entre 5 min antes e 1 min depois do relógio central (a janela do `compliance_record`); texto fora do formato, antigo ou futuro ⇒ `clock_timestamp()`. Sem bloco de exceção (custaria uma subtransação por linha apagada). A poda zera a GUC no início e a varredura a fixa uma vez por lote | `the_instant_the_trigger_writes_is_ignored_outside_a_window_of_the_central_clock` (controle: um minuto atrás é honrado; 2001, 2999 e texto inválido não) |

### Mutações (8; uma proteção por vez, restauração conferida por sha256 do arquivo antes e depois)

| # | Mutação | Resultado |
|---|---|---|
| 1 | a poda não anuncia (Rust) | morta (`an_asset_pruned_from_the_scope_is_announced_…`) |
| 2 | a varredura não anuncia (Rust) | morta (`the_results_of_a_retired_policy_are_announced_…` e `a_failed_announcement_of_a_removal_…`) |
| 3 | o erro transitório volta a ser `Database` (Rust) | morta (`a_transient_failure_is_redelivered_…`; o clippy também acusou código morto) |
| 4 | sem a reconferência do escopo sob a trava (0212) | morta (`an_asset_that_came_back_into_the_scope_…`) |
| 5 | `compliance_expired_exceptions` sem a recusa de sessão (0212) | morta (`the_sweep_of_ended_exceptions_refuses_…`) |
| 6 | a varredura apaga o carimbo de toda política retirada (0212) | morta (`the_results_of_a_retired_policy_are_announced_…`) |
| 7 | o gatilho honra qualquer valor da GUC (0212) | morta (`the_instant_the_trigger_writes_…`) |
| 8 | a varredura não fixa a organização do par antes de anunciar (Rust) | morta (`the_results_of_a_retired_policy_are_announced_…`) |

Sobreviventes: nenhum. Sem mutação própria: o zerar da GUC no início da poda (a poda a fixa de novo logo antes de apagar, então não há observável distinto) e o filtro `to_outcome = 'removed'` das listas.

### Limitações e dívidas deste fechamento

- **Lote inteiro pulado pela reconferência (R3):** a poda devolve só os ativos podados e o worker chama até não voltar linha; se todos os 200 candidatos de uma chamada forem pulados (voltaram ao escopo), o laço termina cedo e os demais candidatos ficam para a corrida seguinte. Não perde dado.
- **Par cortado pelo limite da varredura:** o lote é de **linhas** (500), não de pares; um par cortado volta na chamada seguinte com o resto e gera um segundo evento (chave de dedupe e regras diferentes).
- **Ativo que sai do escopo por expurgo de retenção** continua sem anúncio (decisão do Gerente).
- **Registradas e não implementadas (pedido do Gerente):** R4, subtransações por par no consumidor (medir com N políticas por ativo); R5, a poda partir de `compliance_asset_state` em vez de `DISTINCT` em `compliance_results`; R7 (do relatório do Sênior; o brief o citou sem detalhar); gatilho `removed` `FOR EACH STATEMENT` com tabela de transição em vez de `FOR EACH ROW`.
- Contadores `lost_events()` e `unrecorded_failures()` seguem sem exposição operacional.
- Um erro transitório numa corrida (`process_run`) conta como erro do ativo naquela corrida (a corrida seguinte reavalia); só o consumidor reentrega.

### Executado, não executado, impedido

Executado em 11/11/2026 (banco descartável do `tools/verificar.py`, `CARGO_TARGET_DIR=C:/tarantula-target-p2b`):

- `python -X utf8 tools/verificar.py run --suites evaluation_followup` (sem mutação): `RESUMO: VERDE | passou 7, falhou 0, ignorado 0 | puladas 0 em 0 suíte(s) | impedidas 0 | 15s`. Os oito testes de mutação rodaram com a mesma suíte (uma falha cada, ver acima).
- `python -X utf8 tools/verificar.py run --afetados` (fmt, clippy `-D warnings`, 69 suítes compartilhadas do SERVER, as dedicadas, `agent`): `RESUMO: FALHOU | passou 1199, falhou 1, ignorado 0` (`server/lib` ×1 e `agent/schedule_e2e` ×1 puladas, as de sempre). A **única falha** é `alerts_sources::a_critical_violation_raises_through_the_evaluation_event_and_clears_when_the_configuration_is_fixed` (`tests/alerts_sources.rs:338`): ela compara o payload de `compliance.changed` com `{asset_id, policy_id}` e o payload do `announce` já tinha `policy_revision` e `changes` desde a 0211 (`src/evaluation.rs` no HEAD, linha do `json!`); não vem desta trilha (o arquivo é da T8, não foi tocado) e não foi rodada em um HEAD limpo para confirmar. `migrations_checksums` e as demais suítes da área passaram.

**Não executado:** concorrência real de dois processos na poda (o teste usa uma trava externa no mesmo processo); volume (a varredura e a poda com milhares de pares); o anúncio contra um NATS real; a retenção (cascata) anunciando (decisão: não anuncia). **Impedido:** nada.
