> Parte do [CONTRATO-OND-04](../CONTRATO-OND-04.md) (índice, matriz de permissões, regras transversais e perguntas abertas). Um arquivo por tarefa: trilhas paralelas editam arquivos diferentes. **Rascunho (04-T1), corrigido após a revisão do Sênior. Implementado (seção "Implementação e prova" no fim). Revisão do Sênior recomendada (isolamento, deduplicação).**

## Alertas (04-T8)

Fontes: DEC-025/026/036/129 (P-45, P-46), roadmap 3.4, mockup (Alertas: severidades crítico/médio/baixo, "Reconhecer", "Silenciar", estados `open`/`ack`/`done`), 02-T16 (presença do AGENT), 03-T5/T9/T12/T13/T16/T17 (fontes). Código novo: `Tarantula-SERVER/src/alerts.rs` (+ `alerts_api.rs`), migração `0260_alerts.sql`, `tests/alerts.rs`. **Fontes de alerta NÃO chamam `alert_raise`/`alert_clear` na própria transação** (uma falha ali desfaria a ingestão, o despacho ou o fechamento de mudança, contra T3 e DEC-071): cada fonte só emite um evento de **outbox** (padrão que `config_ingest` já usa) e o **consumidor de T8** (inbox, idempotente, transação própria) chama `alert_raise`/`alert_clear`; condições por tempo ficam com o varredor. Donos dos ganchos nos arquivos alheios (`host_keys.rs`, `retention.rs`, eventos de mudança de T5): ver "Donos dos ganchos" no índice; nenhuma fonte é reescrita além do evento.

### Catálogo fixo (código, não dado de organização)

`severity`: `critical`, `medium`, `low` (Pergunta 5). Limiar = padrão provisório, ajustável por organização **dentro de limites mínimo/máximo** do tipo (`alert_settings`); tipo pode ser desligado (`enabled=false`) exceto os marcados ★ (segurança: nunca desligáveis).

| Tipo | Sev. | Origem / condição | Limiar padrão | Chave de deduplicação | Resolução automática |
|---|---|---|---|---|---|
| `agent_offline` | critical | presença do AGENT (02-T16) sem sessão | 15 min (P-45) | AGENT | sessão de volta |
| `collection_failing` | medium | `asset_configuration_state.consecutive_failures` (**coluna nova**, abaixo) | 3 (P-45) | ativo | próxima coleta ok |
| `auth_failure` | critical | `config.collection_failed` com código de autenticação | 1 | ativo | próxima coleta ok |
| `host_key_changed` ★ | critical | **SERVER:** auditoria `asset_host_key.changed` (`host_keys.rs:461`, hoje só audita: o gancho de outbox é de T8); `host_key_alerts` existe **só no AGENT** e não é fonte do SERVER | imediato | ativo+impressão digital | chave aprovada/revogada por administrador |
| `credential_expiring` | medium → critical ao vencer | `credential_profiles.expires_at` (03-T9) | 14 d (P-45) | perfil | rotacionada |
| `agent_certificate_expiring` | medium → critical ao vencer | certificado do AGENT (02-T9) | 14 d (P-45) | AGENT | renovado |
| `agent_disk_full` | critical | `StorageGuard` em `Paused` (DEC-025) | estado | AGENT | volta a `Normal` |
| `time_untrusted` ★ | medium | tempo não comprovado (DEC-036) com operação suspensa | estado, 5 min (provisório) | AGENT | prova obtida |
| `critical_violation` | critical | `compliance_changes` para `violation` com severidade `critical` (T3) | imediato | ativo+política+regra | volta a `compliant` |
| `evaluation_error` | medium | `error` persistente do motor (T3) | 3 avaliações seguidas | política+regra | avaliação ok |
| `change_outside_window` | medium | versão de configuração fora de qualquer janela do escopo (T12, P-41) | imediato | ativo+versão | **manual** (reconhecer/resolver) |
| `git_export_failed` | medium | `status.stalled` do destino (03-T17 B4) | 1 h parado | destino | exportação ok |
| `retention_error` | medium | execução de retenção com erro (03-T16) | 1 execução | organização | execução ok |
| `package_expiring` | medium | validade do pacote de operação (02-T13) | 7 d (provisório; DEC-128 #4: 45 d, reemissão) | AGENT | reemitido |
| `artifact_backend_unavailable` ★ | critical | saúde do armazenamento de artefatos | 5 min (provisório) | instalação/organização | saudável |
| `change_failed` ★ | critical (`partial`) / medium | mudança `failed` (T5) | imediato | mudança | **manual** |
| `change_uncertain` ★ | critical | mudança `uncertain` (T5) | imediato | mudança | quando resolvida |
| `remediation_cycle_exhausted` ★ | critical | 4.ª correção automática bloqueada (T5) | imediato | ativo+política+regra | **liberação do bloqueio** por `automation.manage` (T5); reconhecer **não** libera nem resolve |
| `change_offline_unverified` ★ | medium | relatório offline `late_unverified` (T7) | imediato | mudança | **manual** |

Os quatro últimos e `evaluation_error` são **acréscimos** exigidos por T3/T5/T7 ao catálogo do roadmap (revisão do Gerente). Tipo fora do catálogo é recusado pela rotina (`unknown_alert_type`).

### Estados

`open → acknowledged → resolved`; `silenced_until` é **atributo** de `open`/`acknowledged`, não estado.

| Transição | Quem/condição | Proibido (gatilho + teste) |
|---|---|---|
| ∅ → `open` | `raise` (rotina da fonte ou varredor) | segundo alerta **aberto** com a mesma impressão digital (índice único parcial); tipo desconhecido; organização diferente do contexto |
| `open` → `acknowledged` | `alert.acknowledge` | reconhecer `resolved`; "desreconhecer" (nunca volta a `open`); reconhecer sem vínculo |
| `open`/`acknowledged` → `resolved` | sistema (condição limpa) ou pessoa (`resolve`, só tipos **manuais**/`resolution=manual`) | sair de `resolved`; resolver por pessoa um tipo de resolução automática (`409 resolution_automatic`: a condição decide) |
| silenciar | `alert.acknowledge`; `until` futuro; operador ≤ 7 d, administrador ≤ 30 d | `until` no passado ou acima do máximo do papel; silenciar `resolved`; silêncio que apague o alerta ou a auto-resolução |

Reincidência de condição resolvida abre **novo** alerta (`recurrence_of`, mesma impressão digital, novo id); alerta aberto que reaparece apenas incrementa `occurrences` e `last_seen_at` (deduplicação). Silêncio vencido: se ainda `open`, emite **uma** nova notificação (T9/T10) e o atributo some. Silêncio suprime **notificação**, nunca o registro nem a resolução.

### Impressão digital e dados (migração 0260)

`fingerprint = SHA-256("tarantula/alert/v1" ‖ organização ‖ tipo ‖ sujeito(kind:id) ‖ discriminador)` com prefixo de tamanho. **Contador de falhas consecutivas (P-45, `collection_failing`).** `asset_configuration_state` hoje só tem `last_attempt_ok`/`last_error_code` (`0150_config_ingest.sql:37-39`), sem contador. A migração **0260 (T8)** acrescenta `consecutive_failures integer NOT NULL DEFAULT 0` e um gatilho `BEFORE INSERT OR UPDATE` que, **somente quando `last_attempt_at` avança** (relatório tardio não altera `last_attempt_at` nem `last_attempt_ok`, `0151`), faz `consecutive_failures = CASE WHEN NEW.last_attempt_ok THEN 0 ELSE OLD.consecutive_failures + 1 END`. Assim a rotina de ingestão (`0150`/`0151`) **não** é substituída (LIÇÕES 12). Teste: 3 falhas ⇒ alerta; sucesso zera; relatório tardio não conta; mutação: gatilho contando relatório tardio.

`alerts` (id, organização, tipo, `fingerprint`, severidade, estado, sujeito (`kind`, `id`, rótulo curto), `detail` jsonb **≤ 2 KiB só com códigos e números** (nunca texto vindo do equipamento, nunca segredo), `first_seen_at`, `last_seen_at`, `occurrences`, `acknowledged_by/at`, `silenced_until/by`, `resolved_at`, `resolution auto|manual`, `resolved_by`, `recurrence_of`), `alert_events` (trilha **imutável** de transições), `alert_settings` (por organização e tipo: `enabled`, limiar com `CHECK` entre mínimo e máximo do tipo). RLS `FORCE`, FKs compostas, `PTA20`; runtime só `SELECT`; escrita por `alert_raise`, `alert_clear`, `alert_acknowledge`, `alert_silence`, `alert_resolve` (`SECURITY DEFINER`, `search_path` fixo). Cada transição enfileira evento de outbox (`alert.opened|escalated|acknowledged|resolved|silence_expired`, ≤ 64 KiB, sem `detail` além dos códigos) que alimenta T9/T10.

**Varredor** (agendador interno, a cada 60 s, por organização não suspensa): avalia as condições **por tempo** (AGENT offline, certificado/credencial, pacote, disco/tempo, backend, `git` parado) com `clock_timestamp()`; condições por evento chegam pelo **outbox** e são levantadas/limpas pelo consumidor em transação própria (falha do alerta é repetida pelo inbox e nunca desfaz a fonte). Item a item: uma fonte com erro não interrompe as outras (LIÇÕES 8). Organização suspensa: o varredor não cria alertas novos de operação, mas **mantém** os existentes.

Retenção: alertas `resolved` e `alert_events` 365 d depois de resolvidos (P-46); abertos nunca purgados; purga item a item.

### API (sob `/api/v1/organizations/{o}/`)

| Rota | Capacidade | Efeito |
|---|---|---|
| `GET alerts` | `alert.read` | lista (cursor; `state`, `severity`, `type`, `asset`, `agent`, `silenced`) e contagem por severidade/estado |
| `GET alerts/{id}` | `alert.read` | detalhe e `alert_events` |
| `POST alerts/{id}/acknowledge` | `alert.acknowledge` | `If-Match`, `Idempotency-Key` |
| `POST alerts/{id}/silence` | `alert.acknowledge` | `{until}` |
| `POST alerts/{id}/resolve` | `alert.acknowledge` | só `resolution=manual`; `If-Match` |
| `GET|PUT alert-settings` | `alert_config.manage` | tipos ligados e limiares (`If-Match`); fora dos limites `400`; desligar tipo ★ `403 alert_type_required` |

### Matriz (T-04)

| Capacidade | Admin. global | Admin. org. | Operador | Leitor |
|---|---|---|---|---|
| `alert.read` | A | A | A | A |
| `alert.acknowledge` | A | A | A (silêncio ≤ 7 d) | — |
| `alert_config.manage` | A* | A | — | — |

### Auditoria

`alert.acknowledged|silenced|resolved_manual`, `alert_settings.updated` (tipos e limiares); criação/resolução automática vão em `alert_events` e **não** na auditoria de usuário (volume). Leitura do Administrador global sem vínculo: `alert.listed|read`.

### Invariantes de segurança

1. Isolamento: alerta, evento e contagens de outra organização invisíveis (RLS) e `404`; fonte só levanta alerta no contexto da própria organização (`PTA20`).
2. `detail` sem segredo nem texto de equipamento (varredura com senha plantada, 03-T9/T10).
3. Deduplicação sob corrida: dois `raise` simultâneos da mesma condição produzem um alerta (índice único parcial + `ON CONFLICT`); teste com transação aberta.
4. Silêncio não remove a resolução automática; resolução automática não depende de silêncio.
5. Tipos ★ não podem ser desligados nem silenciados além do máximo; `host_key_changed` nunca resolve sozinho por tempo.
6. Limite que descarta em silêncio é proibido: estouro de `detail` ⇒ erro registrado, alerta ainda criado com códigos.

### Provas exigidas

`tests/alerts.rs` (banco, `REQUIRE_DB=1`): cada tipo do catálogo gera o alerta pela fonte real (ou fixture dela) e resolve; **falha do consumidor de alerta não desfaz a ingestão/fechamento da fonte e o inbox repete**; `remediation_cycle_exhausted` só resolve por liberação de T5 (reconhecer, silenciar e `resolve` manual não); deduplicação (mesma condição 2×, corrida); reincidência cria novo; silêncio expira e renotifica; resolução automática; reconhecimento não reabre; isolamento entre duas organizações; operador silencia ≤ 7 d e 8 d `403/400`; leitor negado; `alert-settings` fora dos limites; varredor com uma fonte falha; organização suspensa; matriz. **Mutações:** índice de deduplicação; silêncio impedindo auto-resolução; `acknowledged → open`; limite mínimo do limiar; tipo ★ desligável; varredor parando no primeiro erro.

### Riscos

Fontes ainda por existir (`package_expiring`, `agent_certificate_expiring`, presença) dependem de campos de 02/03: lacuna ⇒ tipo fica `unavailable` visível em `alert-settings`, nunca "ok"; tempestade de alertas com milhares de ativos mitigada pela chave por ativo e por T9 (resumo diário).

## Implementação e prova (04-T8, Pleno)

Estado: implementado e provado contra o banco descartável (resultados abaixo). **A revisão do Sênior (RLS, rotinas `SECURITY DEFINER`, deduplicação sob corrida, isolamento) ainda não foi feita.** Nada aqui toca a WEB (04-T14), as notificações (T9/T10), as mudanças (T5/T7), os logs do AGENT (T11) nem as agendas (T12). Quatro pontos mudaram em relação ao rascunho acima, por achados da revisão do Sênior de 04-T1 ou por leitura do código: o contador de falhas é coluna própria mantida por gatilho; a chave de host vem do evento de outbox `asset_host_key.changed` (a auditoria não é fonte); não existe `origin = change_snapshot`; e os limiares seguem DEC-129 P-45/P-46.

### O que entrou, por arquivo

| Arquivo | Conteúdo |
|---|---|
| `Tarantula-SERVER/migrations/0260_alerts.sql` (+ linha em `tests/fixtures/migrations.sha256`) | `asset_configuration_state.consecutive_failures` + gatilho; `alert_catalog()` (19 tipos: severidade, resolução `auto`/`manual`, ★, unidade, padrão/mínimo/máximo, `c_source`/`c_gap`); `alerts`, `alert_events` (trilha imutável), `alert_settings`; índice único parcial por impressão digital; guardas que valem para o dono (inclusive `BEFORE TRUNCATE`); RLS `FORCE`; rotinas `SECURITY DEFINER` com `search_path` fixo e `REVOKE … FROM PUBLIC` também nos gatilhos: `alert_raise`, `alert_clear`, `alert_reconcile` (sistema), `alert_acknowledge`, `alert_silence`, `alert_resolve`, `alert_settings_update` (pessoa), `alert_active_organizations`, `alerts_purge`. |
| `Tarantula-SERVER/src/alerts.rs` | `AlertConsumer` (inbox, consumidor `alerts`), `sweep`/`sweep_organization`/`run_sweeper` (uma fonte por transação, 60 s), `announce_retention`, `purge`. |
| `Tarantula-SERVER/src/alerts_api.rs`, `protocol/admin.openapi.yaml` | 7 operações (`GET alerts`, `GET alerts/{id}`, `POST …/acknowledge|silence|resolve`, `GET|PUT alert-settings`); lint do OpenAPI 0 violações. |
| `authorization.rs` (3 linhas em `catalog!` + braços de `role_rule`), `roles.rs` (3 rótulos), `audit_read.rs` (4 chaves), `lib.rs`, `http.rs`, `tests/authorization_matrix.rs` (7 endpoints × 7 papéis × 6 condições) | Toques mínimos. Capacidades novas: `alert.read` (todos), `alert.acknowledge` (administrador e operador), `alert_config.manage` (administrador). |
| Ganchos (diff mínimo, só outbox) | `host_keys.rs`: evento `asset_host_key.changed` na transação do registro da chave diferente (como `config_ingest`). `evaluation.rs`: `compliance.changed` (`announce_change`) quando `compliance_record` mudou ou removeu algo. `retention.rs`: `announce_retention` por organização ao fim de cada execução do ciclo (transação própria, depois do commit da execução) e `alerts::purge` no mesmo ciclo. `config_ingest.rs`, `git_export.rs`, `dispatch.rs`: **não editados** (os eventos/estados já bastam). |
| `tests/alerts.rs`, `tests/alerts_api.rs`, `tests/alerts_sources.rs`, `tests/alerts_support/` | Suítes de banco (abaixo). |

### Fontes: o que tem fonte real hoje e o que não tem

| Tipo | Fonte hoje | Como chega |
|---|---|---|
| `agent_offline` | `agent_identities.last_seen_at` (a ausência desde o vínculo conta) | varredor |
| `collection_failing`, `auth_failure` | `asset_configuration_state.consecutive_failures` (esta migração) e `last_error_code = authentication_failed` | evento `config.collection_failed`/`version_created` **e** varredor (rede de segurança; fecha o sucesso sem versão nova, que não emite evento) |
| `host_key_changed` ★ | evento `asset_host_key.changed` | consumidor; o varredor só **resolve** (chave não mais candidata, por decisão do administrador); nunca por tempo |
| `credential_expiring` | `credential_profiles.expires_at` | varredor (média → crítica ao vencer) |
| `agent_certificate_expiring` | `agent_certificates.not_after` do certificado mais novo ativo | varredor (média → crítica ao vencer; renovação fecha) |
| `critical_violation` | `compliance_results` (violação, severidade crítica, política ativa na revisão corrente, ativo vivo) | evento `compliance.changed` (o consumidor relê o estado **corrente** do par, então a ordem de chegada não importa) **e** varredor |
| `git_export_failed` | mesma leitura do `stalled` do destino (ligado, com pendência, estado de falha, mais velha que o limiar) | varredor |
| `retention_error` | `retention.run_failed`/`retention.run_succeeded` | consumidor |
| `package_expiring` | `operation_packages.valid_until` | varredor |

**Sem fonte no SERVER hoje (não inventadas; `alert-settings` mostra `availability: unavailable` e o motivo, e nada é levantado):** `agent_disk_full` (`agent_does_not_report_storage`: o `StorageGuard` do AGENT não é relatado ao SERVER), `time_untrusted` ★ (`agent_does_not_report_time_trust`: o motivo `SESSION_ERROR_TIME_UNTRUSTED` está só reservado no protocolo, 02-T14), `evaluation_error` (`no_consecutive_evaluation_counter`: reavaliar com o mesmo erro não grava nada, então "3 avaliações seguidas" não é mensurável; alternativa a decidir: persistência do `error` por tempo, usando `compliance_results.since`), `artifact_backend_unavailable` ★ (`no_storage_health_signal`: não há sinal de saúde do armazenamento), `change_outside_window` (T12), `change_failed` ★, `change_uncertain` ★, `remediation_cycle_exhausted` ★ (T5), `change_offline_unverified` ★ (T7). Os tipos já estão no catálogo, então T5/T7/T12 só chamam `alert_raise`/`alert_clear` quando existirem (e viram `c_source = true` por migração própria).

### Decisões onde o contrato era omisso (o Gerente confirma; valores provisórios)

1. **Reconciliação por conjunto verdadeiro (`alert_apply`).** Para cada tipo de estado, a fonte monta "o que é verdade agora" e a rotina levanta o que falta e resolve o resto do escopo. Eventos e varredor chamam a mesma rotina; perder um evento ou receber fora de ordem não deixa alerta preso. O contador `occurrences` só sobe em levantamento **explícito** (evento/pessoa), não a cada minuto do varredor (não reescreve o que dura).
2. **Janela das leituras do varredor:** `SECURITY DEFINER` com a elevação local da ingestão (0150), restaurada antes de voltar; todas exigem o contexto da organização (`PTA20`) e **recusam sessão de pessoa** (`42501`); as rotinas de pessoa fazem o contrário.
3. **Organização suspensa:** nenhum alerta **novo** (`suspended`), os existentes seguem, o varredor não a visita. O Administrador global reconhece/silencia/configura mesmo suspensa (DEC-060/067); membros já são barrados por `require`.
4. **Tipo desligado** (`enabled = false`): nada novo e, na próxima leitura, os alertas abertos do tipo fecham (`auto`). Tipo ★ não desliga (`CHECK` + `PTA56`).
5. **ETag de `alert-settings`** = maior `revision` das linhas (1 enquanto nada foi ajustado), travada por trava consultiva; `If-Match` com a revisão do documento.
6. **`silence`:** `{"until_unix_seconds": n}` (o contrato dizia `{until}`; os outros recursos usam `*_unix_seconds`); limite 7 d (operador) / 30 d (administrador, global incluso) pelo relógio central; fim do silêncio: o atributo some e, se ainda `open`, um evento `alert.silence_expired`. O silêncio não é emitido como evento (suprime notificação, é com T9/T10).
7. **Eventos de outbox:** `alert.opened` (novo ou reincidência, `recurrence` no payload), `alert.escalated`, `alert.acknowledged`, `alert.resolved`, `alert.silence_expired`; carga só com identificadores e estado (sem `detail`).
8. **`detail` > 2 KiB:** o alerta nasce com `{"detail_overflow": true}` e a trilha registra (nunca descarta o alerta).
9. **Limiares e limites por tipo** (provisórios, não capacidade medida): `agent_offline` 15 min [5, 1440]; `collection_failing` 3 [2, 100]; `auth_failure` 1 [1, 10]; `credential_expiring` e `agent_certificate_expiring` 14 d [1, 90]; `package_expiring` 7 d [1, 45]; `git_export_failed` 60 min [15, 1440]; `time_untrusted` 5 min [1, 60] e `artifact_backend_unavailable` 5 min [1, 60] e `evaluation_error` 3 [1, 20] (sem fonte hoje).
10. **Retenção:** `alerts_purge` apaga item a item (um item que falha é contado, os outros seguem) os `resolved` com mais de 365 d **e** a trilha deles; só roda pelo ciclo do agendador de `retention`. Nunca toca alerta aberto ou reconhecido (e a guarda recusa).
11. **`main.rs`** (integração do Gerente, já feita na `main`): liga `outbox::run_consumer(pool, bus, alerts::CONSUMER, AlertConsumer, …)` e `alerts::run_sweeper(pool, alerts::SWEEP_EVERY, shutdown)`, junto com o consumidor e o worker da avaliação. Os testes desta tarefa provam o consumidor por `outbox::apply` com a linha real da outbox, **não pelo NATS**.
12. **Evento `compliance.changed` e expurgo (mensagem do Gerente, 11/11):** a `main` já emite `compliance.changed` (04-T3, migração 0211; payload `{asset_id, policy_id, policy_revision, changes[...]}`, com SAVEPOINT). O consumidor desta trilha lê só `asset_id` e `policy_id` e **relê o estado corrente do par** (nunca pagina `compliance_changes` por `id`, que não está em ordem de commit), então é compatível. **Ao integrar, o gancho `announce_change` que esta trilha pôs em `evaluation.rs` deve ser descartado em favor do da `main`** (mesmo nome de evento; conflito em Rust, resolver à mão; `tests/alerts_sources.rs` lê as linhas reais da outbox). O expurgo de ativo nunca anuncia: a leitura `compliance` do varredor (a cada 60 s, organização inteira) fecha o alerta aberto cujo par (ativo, política, regra) **não tem mais linha em `compliance_results`** com motivo `resolved_removed` no evento `resolved_auto` da trilha (`detail = {"reason":"resolved_removed"}`), distinto do alerta cuja violação foi corrigida (detail vazio). Teste com controle positivo: `an_alert_whose_pair_has_no_current_state_any_more_is_closed_by_the_periodic_reconciliation` (o par que ainda viola continua aberto, o corrigido fecha sem o motivo, o apagado fecha com ele). Sem nova mutação (limite de 8 já usado).

### Provado, não provado, dívidas

**Provado (banco descartável de loopback via `tools/verificar.py`, `TARANTULA_TEST_REQUIRE_DB=1`; as suítes `alerts`, `alerts_api`, `alerts_sources` e a matriz rodaram com 0 ignorados; contagens finais no relatório da trilha):**

- Catálogo: 19 tipos, 7 ★, 9 sem fonte com motivo; tipo fora do catálogo `PTA50`.
- Deduplicação: duas levantadas seguidas = 1 alerta (`occurrences` 2); corrida determinística (transação A aberta segura a condição, B espera e só conta); reincidência abre alerta novo com `recurrence_of`; escalonamento sobe e nunca desce; o índice único parcial recusa a segunda instância até para o dono (23505).
- Estados e papéis (DB e API): operador/administrador/global reconhecem; leitor e administrador de outra organização não (`42501`/`403`/`404`); revisão velha `412`; reconhecido não volta a `open` (nem por SQL do dono); resolvido é final; silêncio operador ≤ 7 d, administrador ≤ 30 d, passado recusado; silêncio não impede a resolução automática; fim do silêncio notifica uma vez (só se ainda `open`); pessoa só resolve tipo `manual` (`remediation_cycle_exhausted` não resolve por reconhecer, silenciar nem `resolve`).
- Guardas valem para o dono: `UPDATE`/`DELETE` da trilha, `TRUNCATE` das três tabelas, tipo e severidade; a função de runtime só lê; rotinas do sistema recusam sessão e rotinas de pessoa recusam ausência dela; contexto errado `PTA20`.
- Isolamento: RLS por organização em alertas, trilha e ajustes (ajustes só administrador); alerta alheio dá o mesmo `PTA51`/`404` que um inexistente.
- Ajustes: `CHECK` e rotina recusam limiar fora do [mín, máx], tipo sem limiar com limiar e tipo ★ desligado; o documento tem uma revisão (`If-Match`, replay idempotente); tipo desligado não levanta e fecha o que tinha.
- Fontes reais: contador de falhas (só tentativa que avança; relatório tardio não conta; sucesso zera), `collection_failing`/`auth_failure` por evento e por varredor (inclusive sucesso sem versão nova e evento perdido), `critical_violation` pelo evento da avaliação real e pelo varredor (política retirada fecha), `host_key_changed` pela API real (1ª chave e chave repetida não emitem; só o varredor resolve, e só após decisão), `agent_offline` (limiar da organização, vínculo revogado), credencial (média → crítica → rotacionada), certificado (renovação fecha), pacote (reemissão fecha), destino Git parado ≥ 1 h, retenção (ciclo real + purga de 365 d).
- **Falha de alerta não desfaz a fonte:** consumidor que falha recusa a mensagem (sem linha de inbox, sem alerta) e a ingestão e o contador seguem intactos; a reentrega funciona, a terceira é `Duplicate`; carga inválida falha fechada; evento de outra organização age só na dele.
- Varredor: uma fonte com erro não interrompe as outras; organização suspensa não é visitada, não ganha alerta novo e mantém os seus.
- Sem vazamento: senha/hostname plantados em credencial e ativo não aparecem em `alerts`, `alert_events`, `outbox`, `inbox` nem `audit_events` (a varredura acha o texto onde ele existe: controle positivo).
- Matriz de autorização: 7 endpoints × 7 papéis × 6 condições.

**Mutações (8, todas mortas; arquivo restaurado e conferido por hash a cada uma; `0260` = hash do manifesto na data da mutação, `9cb541d5…`; depois da mutação 8 a migração ganhou `resolved_removed` e o hash do manifesto foi recalculado):** (1) índice de deduplicação deixa de ser único (`alerts`: a segunda instância passa); (2) `alert_clear` ignora alerta silenciado (`alerts`: silêncio × resolução); (3) guarda deixa `acknowledged → open` (`alerts`); (4) `CHECK` sem o mínimo do limiar (`alerts`); (5) rotina deixa desligar tipo ★ (`alerts_api`: a camada da rotina é a que dá o `403 alert_type_required`; o `CHECK` sozinho daria 503, então não é redundância muda); (6) varredor para no primeiro erro (`alerts_sources`); (7) gatilho conta relatório tardio (`alerts_sources`); (8) teto do operador 30 d (`alerts`). Nenhuma sobreviveu. Não mutados por limite de 8: o `FORCE` de RLS de cada tabela, o gatilho que recusa `DELETE` fora da purga e a recusa de sessão nas rotinas do sistema (cobertos por testes com controle positivo, sem mutação).

**Não provado / dívidas:**

1. **Nada passa pelo NATS** nem pelo laço do consumidor (`run_consumer`): os testes usam `outbox::apply` com a linha real da outbox. O `main.rs` já liga o consumidor e o varredor (item 11), mas essa ligação também não foi exercitada por teste.
2. **Purga item a item sem item ruim provado:** a rotina isola cada item com `EXCEPTION`, mas não há teste com um item que falhe (não achei como forçar a falha sem DDL em tabela compartilhada). A purga só roda pelo ciclo da retenção (padrão de hora em hora; "60 s" é só o varredor).
3. **Escala:** a leitura `compliance` do varredor monta um `jsonb` com todas as violações críticas da organização (10 mil ativos × regras críticas pode ser grande), e cada `compliance.changed` custa uma releitura do par; nada medido (DEC-015). Hipótese, a medir antes de prometer.
4. **`evaluation_error` sem fonte** (acima): decisão do Gerente sobre o limiar por tempo.
5. **T9/T10 (notificação):** o silêncio só suprime notificação se o consumidor delas olhar `silenced_until` na entrega; os eventos `alert.*` não carregam esse atributo.
6. **Ordem dos eventos de alerta:** chega por outbox (melhor esforço); T9 deve ordenar pela `revision` do payload, não pela chegada.
7. **Relatório tardio na mesma segundo:** tentativa com `observed` igual ao da anterior não avança `last_attempt_at` e, por contrato, não conta.
8. **Backfill:** estados de ativos que já falhavam antes da migração começam em `consecutive_failures = 0` (a contagem recomeça).
9. **Falha do `enqueue`** nos ganchos (host_keys, evaluation) é erro de banco na própria transação da fonte (como em `config_ingest`); é o padrão de outbox, mas é a única forma de um alerta "falhar" a fonte, e só se o banco inteiro falhar.
10. **Conferir (WEB):** 04-T14 precisa de tela para `alert-settings` (tipos `unavailable`) e para os contadores; fora desta tarefa.

### Revisão do Sênior (migração 0261)

A `0260` é imutável; as correções estão em `Tarantula-SERVER/migrations/0261_alerts_review.sql` (só `CREATE OR REPLACE`, mais `DROP`/`CREATE` de `alert_apply`, que ganhou um parâmetro) e em `tests/alerts_review.rs`. Nenhum Rust de produção mudou (`alerts.rs` e `alerts_api.rs` chamam as mesmas rotinas com as mesmas assinaturas).

| Achado | Correção | Prova (`tests/alerts_review.rs`) |
|---|---|---|
| A1 (alta): trava consultiva por item, numa transação por fonte, esgota a tabela de travas (53200) | `alert_raise_core` sem `pg_advisory_xact_lock`: `SELECT … FOR UPDATE` da instância aberta; se não há, `INSERT … ON CONFLICT (organization_id, fingerprint) WHERE state <> 'resolved' DO NOTHING`; quem perde a corrida relê o vencedor (laço de 5, depois `40001`). Trava de linha mora na tupla, não na tabela compartilhada. Sem lote de 500: sem trava consultiva não há o que limitar | 1500 itens abertos e 500 fechados numa transação, **0 travas consultivas** em `pg_locks` ao fim; a corrida determinística de `alerts.rs` (B espera A e só conta) segue verde |
| M1: revisão nova de política fecha e reabre `critical_violation` | a fonte não compara `current_revision`; basta a política estar `active` (a avaliação da revisão nova reescreve ou remove a linha) | publica a revisão 2 e varre antes de reavaliar: mesmo id, ainda reconhecido, mesma `revision` do alerta; idem depois de reavaliar; corrigir ainda fecha (controle) |
| M2: o conjunto presente e o laço que fecha o resto leem instantâneos diferentes | `alert_reconcile` guarda `clock_timestamp()` no início; `alert_apply(…, p_started)` não fecha alerta com `first_seen_at >= p_started` (início nulo é `22023`) | início anterior ao alerta não o fecha; posterior fecha (controle); sem início recusa |
| B1: sucesso no mesmo segundo da falha não zerava | gatilho: `last_attempt_ok IS TRUE` zera mesmo sem avanço; relatório tardio mantém o `OLD`. A migração também zera estados que já estavam assim | falha em T, sucesso tardio (T-20 s) mantém 2, sucesso em T zera, falha seguinte volta a 1 |
| B2 (decisão do Gerente): `auth_failure` só cobria `authentication_failed` | a mesma lista de `0151`: `auth_failed`, `authentication_failed`, `missing_credential`, `invalid_credential`, `LIKE 'credential\_%'` | os 5 códigos levantam; `timeout` e `credentialx` (o `_` é literal) não |
| B3: `jsonb_agg` sem ordem (deadlock consumidor × varredor) | `ORDER BY` pelo sujeito nos 8 agregados | 8 credenciais: a ordem de abertura na trilha é a do `ORDER BY id` do banco |
| B4: `alert_active_organizations` e `alerts_purge` aceitavam sessão | `42501` quando há usuário no contexto | administrador e global recusados nas duas; contexto sem usuário lê e purga (controle) |
| B5: ativo `decommissioned` contava violação crítica | `a.status <> 'decommissioned'` na fonte | dois ativos violando, um desativado: só o outro fica |
| B7 (parcial) | fingerprints em uma passada (`array_agg`, em vez de `||` por item, quadrático) e `NOT EXISTS (… unnest(prints))` no lugar de `<> ANY` | coberto pelas suítes existentes (o que sai do conjunto fecha) |

**Mutações (8, todas mortas por `alerts_review`; a migração foi restaurada e conferida por hash, `cb196ea1…`, a cada uma):** (A1) a trava consultiva volta ao `alert_raise_core`; (M1) a igualdade de revisão volta à fonte; (M2) `alert_apply` sem a guarda `first_seen_at < p_started`; (B1) o gatilho só zera quando o ato avança; (B2) `LIKE 'credential_%'` sem escapar o `_`; (B3) credenciais sem `ORDER BY`; (B4) `alerts_purge` aceita sessão; (B5) a fonte volta a contar ativo `decommissioned`.

**Verificação (2026-11-11, `tools/verificar.py run --suites alerts_review,alerts,alerts_api,alerts_sources,migrations_checksums,retention,authorization_matrix,config_ingest`, banco descartável):** fmt e clippy `-D warnings` ok; 120 passaram, 0 falharam, 0 ignorados.

**Não provado / dívidas.**

1. **A1 sem exceder a tabela de travas:** o banco descartável tem `max_connections=600` (≈ 38 400 posições de trava); estourá-la exigiria dezenas de milhares de alertas. A prova é a ausência de travas consultivas depois do trabalho, com o controle de que o trabalho foi feito. Sem medição de tempo do varredor com milhares de itens (DEC-015).
2. **M2 sem interleaving real:** não há como pausar o varredor entre a leitura do conjunto presente e o laço que fecha o resto a partir do teste; ele exerce a regra (`p_started`) diretamente. A janela real é pequena e o minuto seguinte fecha o que for devido (hipótese, não medida).
3. **Ordem de travas:** B3 ordena as leituras do presente, mas o laço que fecha o resto ordena por `id` do alerta; dois varredores que discordem sobre o que está presente ainda poderiam travar em ordens opostas. Não reproduzido nem provado; a mensagem do inbox é repetida em caso de deadlock.
4. **B7, índice parcial** `compliance_results (organization_id, asset_id) WHERE outcome = 'violation' AND severity = 'critical'`: não criado (sem medição que o justifique, e custa na escrita da avaliação, de outra trilha). Dívida, a decidir com número.
5. **B6** (leituras repetidas de `alert_effective`) e o **`counts` de 365 dias** da API: dívida registrada, sem correção.
6. A dívida 7 acima (mesmo segundo) está **superada** pela B1 para o sucesso; falha repetida no mesmo segundo continua sem contar, por contrato.
