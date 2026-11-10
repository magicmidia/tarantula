> Parte do [CONTRATO-OND-03](../CONTRATO-OND-03.md) (índice, convenções comuns e estado por tarefa). Um arquivo por tarefa: trilhas paralelas editam arquivos diferentes.

## Política de transporte e Telnet (03-T6)

Fontes: [DECISOES](../../DECISOES.md) DEC-038, 074, 113, 126 (#4); [agent-telnet.md](../../desenvolvimento/agent-telnet.md). Código: [`src/transport_policy.rs`](../../../Tarantula-SERVER/src/transport_policy.rs), migração [`0110_transport_policy.sql`](../../../Tarantula-SERVER/migrations/0110_transport_policy.sql), AGENT `src/collector/telnet.rs`. Contrato HTTP: [`admin.openapi.yaml`](../../../Tarantula-SERVER/protocol/admin.openapi.yaml).

### Regra

Telnet (sem criptografia) é **opcional e desligado por padrão** (DEC-038). Só é permitido para um ativo quando a **organização E o ativo** o habilitaram. Um só interruptor ligado, ou nenhum, bloqueia ("habilitação incompleta"). Desligar o interruptor da organização não apaga os dos ativos: ficam guardados e deixam de valer (`telnet_allowed: false`). **Habilitar o transporte não concede permissão nenhuma de operação**: coleta, terminal e mudanças continuam exigindo grant com escopo e validade (DEC-074/DEC-126 #4, `authorization::require`), confirmação e as autorizações de escrita offline (DEC-019/020/035/036).

A regra existe **num lugar**: `transport_policy::telnet_allowed(&OrganizationTransport, &AssetTransport)`; `load_for_asset`/`telnet_allowed_for` leem os dois interruptores na transação do pedido (contexto RLS definido) e **falham fechado** (ativo inexistente, excluído ou invisível = tudo desligado). O despachante de coleta (03-T13) e a montagem do pacote assinado (02-T13) **devem** chamá-las. O pacote/job entregue ao AGENT carrega `telnet_organization_enabled` e `telnet_asset_enabled` **separados** (estrutura `TransportPolicy` do AGENT; ausente = desligado) e o AGENT confere de novo antes de abrir o soquete. Nada disso foi ligado ao despacho ainda (não existe).

### Dados (migração 0110)

| Tabela | Conteúdo | Escrita |
|---|---|---|
| `organization_transport_policy` | `organization_id` (PK), `telnet_enabled`, `revision` | administradores (INSERT/UPDATE); sem DELETE |
| `asset_transport_policy` | (`organization_id`, `asset_id`) (PK, referência composta ao ativo, `ON DELETE CASCADE`), `telnet_enabled`, `revision` | idem |

- **Sem linha = padrão** (`telnet_enabled: false`, `revision: 1`); a primeira escrita cria a linha na revisão 2 e por isso cita a revisão 1 no `If-Match`. A revisão só avança de um (gatilho, vale também para o dono do schema).
- **RLS com `FORCE`.** Leitura: administrador global ou membro ativo de organização ativa (o despachante lê no contexto de quem pede; o operador precisa saber por que uma coleta foi recusada). Escrita: `tarantula.is_organization_administrator(organization_id)` (global ou administrador ativo da organização ativa). O runtime só tem `SELECT`, `INSERT` e `UPDATE` das colunas `telnet_enabled`, `revision`, `updated_at`.
- Gatilho do ativo: criar ou alterar a política de um ativo **excluído** é recusado (`23503`), com trava compartilhada no ativo. A limpeza definitiva do ativo leva a linha (cascata; testado com `purge_deleted_assets`).

### API (sob `/api/v1`; `401` antes de qualquer outra coisa; Problem Details; escrita com `Idempotency-Key` e `If-Match`)

| Operação | Rota | Quem | Resultado |
|---|---|---|---|
| ler da organização | `GET /organizations/{o}/transport-policy` | `transport_policy.read`: todo membro; administrador global sem vínculo deixa `transport_policy.read` na auditoria (DEC-105) | `{organization_id, telnet_enabled, revision}` + `ETag` |
| alterar da organização | `PUT /organizations/{o}/transport-policy` `{"telnet_enabled": bool}` | `transport_policy.manage`: **só administradores**; a autorização vem antes da leitura do corpo (um leitor com corpo inválido recebe `403`) | `200` + `ETag`; `412` revisão antiga; `409` mesma chave com outro conteúdo |
| ler do ativo | `GET /organizations/{o}/assets/{a}/transport-policy` | `transport_policy.read` | `{organization_id, asset_id, telnet_enabled, organization_telnet_enabled, telnet_allowed, revision}`; ativo excluído/de outra organização `404` |
| alterar do ativo | `PATCH /organizations/{o}/assets/{a}/transport-policy` `{"telnet_enabled": bool}` | `transport_policy.manage` | idem; um operador, mesmo com todos os grants, recebe `403` |

Corpo estrito (campo desconhecido, ausente, nulo ou não booleano: `400`; PUT sem o campo: `errors.telnet_enabled = required`). Administrador de outra organização recebe `404`; organização suspensa: `403`.

### Auditoria (DEC-105; só o booleano e a revisão)

`transport_policy.updated` (`{transport, enabled, revision}`) e `transport_policy.asset_updated` (`{transport, asset_id, enabled, revision}`), mais `transport_policy.read` e `transport_policy.asset_read` quando o administrador global lê sem vínculo. Pedido recusado não gera evento. A chave `transport` entrou na lista de detalhes visíveis de `audit_read.rs` (`DETAIL_KEYS`).

### Matriz T-04

`Capability::TransportPolicyRead` (todo papel) e `TransportPolicyManage` (administrador da organização e global); nenhuma das duas é operação (`is_operation`) nem grant concedível. As quatro rotas entram em `tests/authorization_matrix.rs` (células por papel × estado) e `GET /roles` as lista.

### Provas

`cargo test -p tarantula-server --lib transport_policy` (decisão pura, 4 combinações) e, com o PostgreSQL descartável (`TARANTULA_TEST_REQUIRE_DB=1`, dono NOSUPERUSER NOBYPASSRLS, `TARANTULA_TEST_MIGRATION_DATABASE_URL`, `TARANTULA_TEST_DATABASE_URL`), `--test transport_policy` (11 testes), `--test authorization`, `--test authorization_matrix`, `--test roles`, `--test contract`, `--test migrations_checksums`. Cada proteção foi provada por mutação (a lista consta de [agent-telnet.md](../../desenvolvimento/agent-telnet.md)).

### Limites conhecidos

- Só `telnet_enabled` existe; outros transportes (SSH, REST, SNMP) não têm interruptor (estão sempre disponíveis conforme o modelo e a credencial).
- Não há interruptor em massa por site/tag e a WEB ainda não tem tela (contrato HTTP pronto).
- Desligar o interruptor não derruba sessões Telnet já abertas nem cancela trabalho já aceito (DEC-067: o trabalho aceito mantém a autorização original); a validade do pacote assinado e o encerramento são do despachante (03-T13).
- O padrão de leitura é por membro; se a organização preferir esconder a política de operadores e leitores, basta mover `TransportPolicyRead` na tabela de papéis (e a política RLS de leitura).

