> Parte do [CONTRATO-OND-04](../CONTRATO-OND-04.md) (índice, matriz de permissões, regras transversais e perguntas abertas). Um arquivo por tarefa: trilhas paralelas editam arquivos diferentes. **Rascunho (04-T1), corrigido após a revisão do Sênior. Revisão do Sênior recomendada (isolamento, deduplicação).**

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
