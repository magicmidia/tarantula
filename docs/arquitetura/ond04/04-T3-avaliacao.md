> Parte do [CONTRATO-OND-04](../CONTRATO-OND-04.md) (índice, matriz de permissões, regras transversais e perguntas abertas). Um arquivo por tarefa: trilhas paralelas editam arquivos diferentes. **Rascunho (04-T1), corrigido após a revisão do Sênior.**

## Motor de avaliação e resultados (04-T3)

Fontes: ARQUITETURA ("Todo resultado precisa diferenciar aprovação, violação, não aplicável e dados insuficientes/erro. Ausência de dado não equivale a conformidade… horário de avaliação explícito"), DEC-015/105/129, 03-T11/T12 (versões, fatos, representação sanitizada), 03-T2 (outbox/inbox). Código novo: `Tarantula-SERVER/src/evaluation.rs` (núcleo **puro**, sem banco, sem relógio), `evaluation_worker.rs` (consumidor/lotes), migração `0210_compliance.sql`, `tests/evaluation.rs`. A função pura `evaluate_asset(entrada, revisão, agora) -> Vec<Resultado>` é **a mesma** usada pela simulação (T4): proibido ter duas implementações.

### Entrada e determinismo

Por (ativo, política, revisão): a representação **sanitizada normalizada** da versão corrente (`asset_configuration_state.current_version_id`, `0150_config_ingest.sql:30`; nunca a bruta nem a normalizada bruta, P-14: evidência nunca carrega o que a redação do modelo não escondeu), os `asset_facts` com `observed_at`, as exceções vigentes e o instante `evaluated_at` **passado como argumento** (regras temporais reproduzíveis; nada lê `now()` dentro do motor). Mesma entrada ⇒ mesma saída byte a byte (teste de propriedade: 2 execuções e permutação da ordem das regras). **Idade do dado:** o instante de referência de uma coleta é o **mínimo** entre o `observed_at` do AGENT e o instante central de recebimento (um relógio adiantado não rejuvenesce o dado; DEC-036), e a idade da **configuração** vem de `asset_configuration_state.last_collected_at` (`0150:35`: última coleta **bem-sucedida**, com ou sem conteúdo novo), **não** do evento `config.version_created`, que só sai com conteúdo novo (`config_ingest.rs:620-633`): sem isso uma configuração estável vira `stale` depois de `max_data_age_seconds` (7 d) mesmo coletada a cada hora. A idade de um fato usa o mesmo mínimo sobre o `observed_at` do fato.

Regex só por `device_model::pattern` (tempo linear). Orçamento por avaliação (provisório, código fixo; estouro vira `error` com código, nunca `compliant`) **determinístico, sem relógio**: entrada ≤ 16 MiB e ≤ 400 000 linhas, **trabalho ≤ 64 000 000 unidades** (soma de linhas varridas × regex executadas por regra, contadas pelo próprio motor; 400 000 linhas × 128 regex ≈ 51 milhões, valor a **medir**), ≤ 20 evidências por regra, cada linha de evidência truncada em 256 caracteres. O núcleo não lê relógio (linha acima) e produz o mesmo resultado na simulação (T4) e na produção; um limite em segundos tornaria o resultado dependente da máquina. O relógio existe só como **watchdog do worker** (provisório 30 s por ativo): ao estourar, o worker **aborta a tarefa sem gravar resultado algum** (nem `error`), conta o ativo em `evaluation_runs` como `watchdog_aborted` e a tarefa volta à fila (no máximo 3 vezes, depois fica visível no lote como erro); o estado corrente anterior permanece.

### Resultados canônicos

| Valor (`outcome`) | Quando | Nota |
|---|---|---|
| `compliant` | regra aplicável, dados válidos, condição satisfeita | nunca por ausência de dado |
| `violation` | aplicável, dados válidos, condição **não** satisfeita | leva `severity` e evidência |
| `not_applicable` | `when` falso; ou exceção vigente (`reason = excepted`, com id) | exceção **nunca** vira `compliant`; some das contagens de violação e da correção automática |
| `insufficient_data` | sem versão de configuração; coleta/fato mais velho que `max_data_age_seconds` (a idade conta do `observed_at` central, DEC-036); `fact` ausente; última tentativa falhou e a versão é velha demais; modelo do ativo sem o fluxo/fato necessário | **≠ `compliant`**; `reason` em código (`no_version`, `stale`, `fact_missing`…) |
| `error` | regex que não compila, tipo de fato inesperado, estouro de orçamento, falha interna | alerta só se persistir (T8: `evaluation_error`); código estável, sem texto de driver |

Severidade do resultado = da regra, senão a padrão da política. `violation` e `error` guardam `evidence`: `[{line_no, text}]` (≤ 20, só da representação sanitizada) e `explanation` em **código + parâmetros** (`line_missing{pattern_id}`, `count_out_of_range{found,min,max}`…), nunca texto livre construído de conteúdo de equipamento.

### Impressão digital determinística

`fingerprint = SHA-256( "tarantula/compliance-result/v1" ‖ org ‖ ativo ‖ política ‖ revisão ‖ regra ‖ id da versão (ou fatos: lista ordenada de nome:observed_at) ‖ outcome ‖ SHA-256(evidência canônica) )` com prefixo de tamanho em cada campo (como `occurrence_id`, 03-T14). Não entra `evaluated_at`. **Quando grava mudança:** sob trava da linha corrente (`compliance_results … FOR UPDATE`), grava em `compliance_changes` **sempre que a impressão digital nova difere da impressão digital CORRENTE** de `compliance_results` do mesmo (ativo, política, regra), e atualiza o corrente. Reavaliar com as mesmas entradas dá a mesma impressão digital, igual à corrente, e **não cria** registro nem reescreve o corrente. **Não há `UNIQUE` global por impressão digital** (um `ON CONFLICT DO NOTHING` por impressão digital suprimiria a retransição: `violation` fp2 → `not_applicable` por exceção → exceção vence → `violation` com a mesma versão e a mesma evidência, fp2 de novo: a segunda `violation` não seria gravada e `critical_violation` não reabriria). Idempotência de reentrega do evento: o mesmo evento reprocessado produz a impressão digital já corrente e nada muda.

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
