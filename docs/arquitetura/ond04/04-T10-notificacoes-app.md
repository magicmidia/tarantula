> Parte do [CONTRATO-OND-04](../CONTRATO-OND-04.md) (índice, matriz de permissões, regras transversais e perguntas abertas). Um arquivo por tarefa: trilhas paralelas editam arquivos diferentes. **Rascunho (04-T1).**

## Notificações in-app, o sino (04-T10)

Fontes: roadmap 3.4 ("sino in-app por usuário"), mockup (sino do cabeçalho com lista e contador), [04-T8](04-T8-alertas.md) (eventos), DEC-105. Código novo: `Tarantula-SERVER/src/user_notifications.rs`, migração `0280_user_notifications.sql`, `tests/user_notifications.rs`.

### O que é

Cada notificação é uma **linha por usuário** (`user_notifications`), criada por um consumidor do outbox a partir dos eventos de alerta (`alert.opened`, `alert.escalated`, `alert.silence_expired`, `alert.resolved` só para quem já recebeu a abertura) e de eventos internos (`notification.dead_letter`, T9). Não substitui o alerta: aponta para ele (`alert_id`) e carrega só código, severidade, sujeito (rótulo curto) e instante. Sem texto de equipamento, sem segredo.

**Quem recebe (Pergunta 8, provisório):** membros com vínculo ativo de papel Administrador da organização ou Operador; Leitor não. O consumidor resolve os destinatários **no momento do evento** (vínculo ativo, organização não suspensa para criar) e grava uma linha por usuário. Preferências individuais (silenciar tipo) ficam fora da v1.

### Estados

`unread → read`. Final. Proibido: `read → unread`, editar conteúdo, ler/marcar linha de outro usuário (inclusive um administrador), criar para usuário sem vínculo ativo. Marcar lida é idempotente. Linha duplicada por reentrega: `UNIQUE (user_id, dedupe_key)`.

### Dados (migração 0280)

`user_notifications` (id, organização, `user_id`, `alert_id`, `kind`, `severity`, `subject` (kind, id, rótulo ≤ 80), `codes` jsonb ≤ 512 B, `created_at`, `read_at`, `dedupe_key`). RLS `FORCE` com **duas** condições: organização do contexto **e** `user_id = usuário atuante`; vínculo revogado ⇒ linhas invisíveis e purgadas pelo varredor (item a item). Criação só pela rotina `user_notification_create` (`SECURITY DEFINER`, `PTA20`); o runtime só `SELECT` (suas linhas) e `UPDATE (read_at)` das próprias. Retenção provisória: 90 dias após `created_at`, lidas ou não (Pergunta 15); tetos: 500 linhas por usuário e organização (a mais antiga **lida** cai primeiro; **nunca** descarta não lida em silêncio: ao encher de não lidas, a mais antiga não lida é agregada em um contador `overflow` visível).

### API (sob `/api/v1/organizations/{o}/`)

| Rota | Capacidade | Efeito |
|---|---|---|
| `GET notifications` | `notification.read` | **as do próprio usuário**; cursor, filtros `unread`, `severity`, `kind` |
| `GET notifications/unread-count` | `notification.read` | contador por severidade (barato: índice parcial) |
| `POST notifications/{id}/read` | `notification.read` | marca lida (idempotente); de outro usuário `404` |
| `POST notifications/read-all` | `notification.read` | marca todas as próprias, com `before` opcional |

Sem WebSocket: a WEB faz *polling* (T14: contador a cada 30 s com a aba visível; lista ao abrir o painel).

### Matriz (T-04)

| Capacidade | Admin. global | Admin. org. | Operador | Leitor |
|---|---|---|---|---|
| `notification.read` (só as próprias linhas) | A | A | A | A |

Leitor tem a capacidade mas **nunca recebe linhas** (não é destinatário): lista vazia, não `403`. O Administrador global só vê as suas, mesmo com acesso à organização (privacidade entre usuários).

### Auditoria

Nenhuma de leitura/marca (volume, DEC-105: leituras de membro não são auditadas). Erros do consumidor (poison) pelo mecanismo do inbox (`failed` + auditoria de 03-T2).

### Invariantes de segurança

1. **Privacidade entre usuários** com RLS, não só filtro de API: conectar como runtime com contexto do usuário B e tentar ler/atualizar a linha de A ⇒ zero linhas / `42501`; vale para o administrador da organização e o global.
2. Vínculo revogado ou organização suspensa: não cria linha nova; as existentes deixam de ser legíveis ao revogado.
3. Conteúdo sem segredo nem texto de equipamento (varredura).
4. Reentrega do evento não duplica (`UNIQUE`); evento da organização X nunca cria linha em Y (organização do *subject*).

### Provas exigidas

`tests/user_notifications.rs`: privacidade (A × B, administrador × operador, global × membro) por API e por SQL; destinatários por papel (leitor nenhum, com controle positivo operador); vínculo revogado entre o evento e a leitura; idempotência de criação e de marcar lida; `read-all` só das próprias; teto sem perder não lida; isolamento entre organizações; matriz. **Mutações:** RLS só por organização (sem `user_id`); `UNIQUE` de duplicata; destinatário "leitor"; `read → unread`; purga que apaga não lida sem contador.

### Riscos

Fan-out: um alerta de organização com centenas de membros gera centenas de linhas (limitado por papéis destinatários e pelo teto por usuário); o contador de 30 s por usuário/aba é carga contínua — medir antes de prometer escala.
