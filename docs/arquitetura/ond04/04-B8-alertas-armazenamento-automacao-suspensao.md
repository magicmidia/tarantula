# Parte do CONTRATO-OND-04: alertas de armazenamento cheio, correção automática pulada e mudança parada por suspensão (B8)

## Alertas de armazenamento, automação e suspensão (B8)

**Problema.** O catálogo de alertas (04-T8) não tinha fonte para três fatos que o SERVER já conhece: o volume do AGENT cheio (`agent_storage_state`, 0610, FIM-B: era a "dívida" de alerta persistente), a correção automática que não executou (`automation.skipped`, 07-T18: "consumidor de alertas é de 04-T8") e a mudança que espera numa organização suspensa (04-T7; `aceite-v1`: "organização suspensa não gera alerta de mudança").

**Desenho (mesmo mecanismo: catálogo, `alert_apply` com deduplicação por impressão digital, resolução automática pela mesma leitura).** Migração **0670** (`0670_alerts_storage_automation_suspension.sql`), sem tabela nem evento novos; `alert_catalog` refeito da 0550, `alert_raise_core` da 0261 (uma condição) e `alert_reconcile` da 0630 (três ramos e a lista de fontes) — LIÇÕES 12a.

| Tipo | Severidade | Fonte (`alert_reconcile`) | Sujeito / discriminador | Fecha quando |
|---|---|---|---|---|
| `agent_disk_full` (já no catálogo, agora com fonte) | crítica | `agent_storage`: último estado `full` de AGENT com vínculo ativo | `agent` / — | estado volta a `low`/`ok`, ou o vínculo acaba |
| `agent_disk_low` (novo) | baixa | `agent_storage`: último estado `low` | `agent` / — | idem |
| `automation_skipped` (novo) | média | `automation`: a ÚLTIMA decisão de (ativo, política, regra) é `skipped` e o episódio (`since`) ainda é a violação corrente | `asset` / `política:regra`, detalhe só o código | decisão `applied` depois (renovação reabre o episódio), violação some ou vira outro episódio, ativo some |
| `change_organization_suspended` (novo) | média | `suspended_changes`: mudança `requested`/`authorized`/`prepared` com a organização suspensa | `change` / — | organização reativada ou mudança encerrada |

- **Eventos.** O consumidor trata também `automation.skipped` e `automation.applied` (já emitidos por `automation.rs::record`): relê a fonte `automation` do ativo do evento (o alerta diz o que as decisões dizem AGORA, como em 04-T8b). Armazenamento e suspensão não têm evento: o varredor (60 s) lê o estado. `SOURCES` passou de 9 para 12.
- **Exceção declarada à regra "organização suspensa não abre alerta novo" (04-T8 §3, DEC-067).** `change_organization_suspended` É a suspensão: só ele é aberto com a organização suspensa (`alert_raise_core`, condição `p_type <> 'change_organization_suspended'`), e só ele é lido em organização suspensa (`alerts::sweep` chama `alert_suspended_organizations()` e roda apenas essa fonte). Os outros tipos continuam recusados (`suspended`); os alertas existentes seguem como estão. Notificações de organização suspensa continuam mudas (0270): o alerta é visível ao Administrador global na lista. **Decisão do Gerente conferir**: se a regra deve valer sem exceção, retirar o tipo e o ramo.
- **WEB.** Só rótulos PT-BR em `resources/js/lib/alerts.ts` (`TYPES`: lista de alertas, regra de notificação e sino já usam esse mapa); sem visual novo.

**Provas (banco descartável, ver relatório).** `alerts_sources::a_full_or_low_volume_of_an_agent_raises_and_closes_with_the_state_it_reported` (gera, deduplica, full→low→ok, vínculo revogado, isolamento de organização); `automation::a_skipped_correction_alerts_once_and_the_one_that_applies_closes_it` (fluxo real do motor: pulo, evento, redelivery, renovação e aplicação); `alerts_changes::a_change_held_by_a_suspended_organization_alerts_until_it_is_reactivated` (controle ativo sem alerta, suspensa gera uma vez, outro tipo continua recusado, reativada fecha). Testes de contagem do catálogo (`alerts.rs`, `alerts_api.rs`) atualizados: 19 → 22 tipos, `agent_disk_full` disponível.

**Não provado / dívidas.** Armazenamento: o alerta nasce na leitura do varredor, não no ato do relato (até 60 s); AGENT que para de relatar mantém o último estado (o `agent_offline` cobre). Sem medição de carga. A suspensão não notifica por canal (organização suspensa silencia notificações).
