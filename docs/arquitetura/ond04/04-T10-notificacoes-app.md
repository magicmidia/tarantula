> Parte do [CONTRATO-OND-04](../CONTRATO-OND-04.md) (índice, matriz de permissões, regras transversais e perguntas abertas). Um arquivo por tarefa: trilhas paralelas editam arquivos diferentes. **Rascunho (04-T1). Implementado (seção "Implementação, provado, não provado, dívidas" no fim; nomes reais: `src/notifications_inapp.rs`, `src/notifications_inapp_api.rs`, migração `0280_user_notifications.sql`, `tests/notifications_inapp.rs`).**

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

## Implementação, provado, não provado, dívidas (04-T10, Pleno)

Estado: implementado e provado contra o banco descartável; a revisão do Sênior não é obrigatória para esta tarefa (índice), mas ela toca RLS, rotinas `SECURITY DEFINER` e isolamento entre pessoas, então fica recomendada. Nada aqui toca a WEB (04-T14), as mudanças (T5), as agendas (T12) nem `main.rs`.

### O que entrou, por arquivo

| Arquivo | Conteúdo |
|---|---|
| `Tarantula-SERVER/migrations/0280_user_notifications.sql` (+ linha em `tests/fixtures/migrations.sha256`) | `user_notifications` (uma linha por pessoa, `UNIQUE (user_id, dedupe_key)`, FK composta para o vínculo, sem FK para o alerta), `user_notification_state` (um registro por pessoa e organização: trava de linha do teto e contador `overflow`); gatilho de guarda (o conteúdo nunca muda, a linha é lida uma vez, no instante do banco, e nunca volta a não lida, vale para o dono); RLS `FORCE` com **três** condições (organização do contexto, pessoa do contexto e vínculo ativo) mais a política do dono; runtime só `SELECT` e `UPDATE (read_at)`; rotinas `SECURITY DEFINER` com `search_path` fixo e `REVOKE … FROM PUBLIC`: `user_notification_create` (consumidor, sistema: `PTA20`, recusa sessão), `user_notification_read_all` (pessoa), `user_notification_purge` (sistema). Índices: lista, contador parcial (não lidas), por alerta e por idade. |
| `src/notifications_inapp.rs` | `UserNotificationConsumer` (inbox, consumidor `user_notifications`) e `purge`. |
| `src/notifications_inapp_api.rs`, `protocol/admin.openapi.yaml` | 4 operações sob `/organizations/{o}/`: `GET notifications`, `GET notifications/unread-count`, `POST notifications/{id}/read`, `POST notifications/read-all`. Lint do OpenAPI: 0 violações (132 caminhos, 189 operações, 2026-11-11). A consulta nunca nomeia a pessoa: quem diz de quem são as linhas é a RLS. |
| `authorization.rs` (1 linha em `catalog!` e o braço de `role_rule`), `roles.rs`, `lib.rs`, `http.rs`, `tests/authorization_matrix.rs` | Capacidade nova `notification.read` (todos os papéis, leitor incluído), sem contagem escrita à mão (`Capability::ALL`). Matriz: 3 endpoints (lista, contador, `read-all`) × 7 papéis × 6 condições; `POST …/{id}/read` precisa de uma linha da própria pessoa e é provado em `notifications_inapp.rs`. |
| `src/notifications.rs` | Uma linha: a purga horária das entregas (04-T9) chama também `notifications_inapp::purge`, então não há segunda tarefa para iniciar. |
| `tests/notifications_inapp.rs` | 12 testes (abaixo). |

### Decisões onde o contrato era omisso (o Gerente confirma; valores provisórios)

1. **Quem recebe um fim de alerta:** quem tem uma linha de início (`alert.opened`, `alert.escalated` ou `alert.silence_expired`) daquele alerta e ainda é destinatário elegível; "recebeu" é existir a linha, lida ou não.
2. **Eventos que não fazem linha:** alerta `resolved` quando chega um evento que não é o fim (veio e foi antes de o consumidor ler); `alert.opened`/`alert.escalated` de alerta silenciado no instante do consumo (o silêncio suprime a notificação, T8; o fim do silêncio faz o seu `alert.silence_expired`); organização suspensa (DEC-067); pessoa suspensa ou sem vínculo ativo.
3. **`notification.dead_letter`:** só **administradores da organização** (quem pode reenviar; T9 diz "administradores"); `code = delivery_dead`, severidade `medium`, sujeito `notification_channel` com o nome do canal como rótulo (até 80, sem controle) e `codes = {attempts, reason}` (o `last_error`, que é um código).
4. **`codes`:** o mesmo filtro da 04-T9 (`notification_codes`: números, booleanos e códigos curtos); acima de 512 B a linha diz `{"codes_overflow": true}` (nunca corta em silêncio).
5. **Teto de 500:** trava de **linha** (`user_notification_state … FOR UPDATE`), não consultiva (a lição da 04-T8/A1: milhares de destinatários numa transação esgotariam a tabela de travas). A mais antiga **lida** cai primeiro; se todas forem não lidas, cai a mais antiga não lida e `overflow` sobe; `read-all` **sem** `before_unix_seconds` zera o contador, com ele não.
6. **`read-all` por Administrador global sem vínculo:** não é erro, marca 0 (ele não tem linhas); a lista dele é vazia. Sem auditoria, como o contrato diz (a DEC-105 audita leitura de quem age sem vínculo, mas ele não lê nada de ninguém).
7. **Marcar lida** não pede `Idempotency-Key` (`x-idempotent-by-nature`): a leitura é final. O instante é o `clock_timestamp()` do banco (o gatilho sobrescreve o que a pessoa mandar).
8. **Purga:** 90 dias, e as linhas de quem deixou de ser membro ativo, item a item. A rotina eleva o contexto global só para **ler** os vínculos de todas as organizações; **achado durante a prova:** sem a elevação a RLS escondia os vínculos e a purga apagava a linha de todo mundo (o teste de retenção tem uma organização "espectadora" para provar que isso não volta).

### Ligação em `main.rs` (do Gerente)

```text
tokio::spawn(outbox::run_consumer(pool.clone(), bus.clone(), notifications_inapp::CONSUMER,
    notifications_inapp::UserNotificationConsumer, options, shutdown.clone()));
```

A purga do sino já roda no worker da 04-T9 (`run_worker`); nada mais a ligar.

### Provado

`tools/verificar.py run --suites notifications_inapp,notifications,notifications_egress,migrations_checksums,authorization_matrix,contract,roles,authorization,alerts,alerts_api,alerts_review,outbox,rls,audit_read,credential_profiles` (2026-11-11, `CARGO_TARGET_DIR=C:/tarantula-target-p2b`, banco descartável de loopback, `TARANTULA_TEST_REQUIRE_DB=1`): fmt e clippy `-D warnings` ok; **passou 180, falhou 0, ignorado 0**; `notifications_inapp` 12 testes.

- Destinatários: administrador e operador recebem; leitor, pessoa suspensa, vínculo revogado e Administrador global sem vínculo, não; o conteúdo (código, severidade, sujeito com o `hostname`, `codes`); reentrega do evento e a rotina chamada duas vezes não duplicam, e outra revisão do mesmo alerta é outra linha (o controle da chave única).
- Conteúdo: senha e texto plantados no `detail` do alerta não aparecem em `user_notifications` nem na outbox; a varredura acha o texto onde ele existe (o alerta).
- Fim do alerta: só para quem recebeu o início (um operador que entrou depois não recebe), alerta silenciado ou resolvido antes do consumo não faz linha (controle: o alerta não silenciado faz).
- Dead letter: administradores sim, operador e leitor não; evento de outra organização não cria nada.
- Privacidade entre pessoas, por **SQL como runtime** (contagem e `UPDATE` da linha alheia: 0 linhas; Administrador global com contexto global: 0; pessoa em contexto de outra organização: 0; vínculo revogado: 0) **e pela API** (`404` para a linha alheia, a do Administrador global e uma inexistente; `200` para a própria): nenhuma marca alheia aconteceu.
- Lista (cursor, `unread`, `severity`, `kind`, `400` e a ordem `401` → `404` → `403` → `400`), contador por severidade, `read` idempotente, `read-all` só das próprias linhas, com `before` e sem ele, corpo inválido `400` e grande `413` depois de `401`.
- Guarda: lida uma vez com o instante do banco (a pessoa manda um instante passado e o banco o troca), nunca volta a não lida e o instante não muda, para a pessoa e para o dono; o conteúdo nunca muda; o runtime não insere nem apaga (`42501`).
- Rotinas: recusa de sessão (`user_notification_create`, `user_notification_purge`), `read_all` sem pessoa, contexto errado `PTA20`, evento malformado `22023`, com o controle de cada chamada certa.
- Isolamento: evento que nomeia o alerta de outra organização não cria linha; carga inválida falha fechada; organização suspensa não cria e, reativada, cria.
- Teto: 495 não lidas + 5 lidas, mais um evento: cai a mais antiga lida, `overflow` 0; 500 não lidas: cai a mais antiga não lida e `overflow` 1 na API; o contador é da pessoa; `read-all` com limite não o zera e sem limite zera.
- Retenção: 100 dias (lida e não lida) e linhas de membro revogado saem, as de 10 dias e as frescas ficam, uma organização espectadora não perde nada.
- Matriz: 3 endpoints × 7 papéis × 6 condições (`notification.read`).

**Mutações (4 desta tarefa; as outras 4 do limite de 8 da trilha estão em 04-T9; cada uma restaurada e conferida por hash, `0280` = `ac0bc5c7...` no manifesto):** (1) a RLS só pela organização (sem a pessoa): 7 testes morrem, entre eles o da privacidade (a pessoa vê as linhas dos outros); (2) o leitor como destinatário: 3 testes morrem; (3) o gatilho deixa `lida → não lida`: morre o teste da guarda; (4) o teto derruba a não lida sem contar: morre o teste do teto (`overflow` 0 em vez de 1). Nenhuma sobreviveu. Não mutados, com teste e controle positivo: a `UNIQUE (user_id, dedupe_key)` (o teste da reentrega e o da outra revisão), o `FORCE` de RLS da tabela de estado, a recusa de sessão das rotinas e a conferência de vínculo ativo na RLS (o teste do vínculo revogado).

### Não provado / dívidas

1. **NATS e o laço de `run_consumer`:** o consumidor é exercido por `outbox::apply` com as linhas reais da outbox (como em T8 e T9); a ligação do consumidor em `main.rs` não foi exercitada.
2. **Purga com item que falha:** a rotina isola cada item com `EXCEPTION`, mas não há como forçar a falha de um `DELETE` sem DDL; só o caminho feliz foi provado.
3. **Escala (DEC-015, nada medido):** a criação custa 4 comandos por destinatário e um `count` das linhas da pessoa (até 500); um alerta de organização com centenas de membros faz centenas de linhas na mesma transação do consumidor; o contador de 30 s por aba é carga contínua (índice parcial ajuda, sem medição). Fan-out e teto de 500 são provisórios.
4. **Reabrir um vínculo:** as linhas de um vínculo revogado ficam invisíveis na hora e são apagadas na próxima purga (até ~1 h); se o vínculo voltar antes, elas reaparecem; depois, não.
5. **`user_notification_state`:** um registro por pessoa e organização nunca é apagado (pequeno; limpar com o vínculo é decisão futura).
6. **Preferências individuais** (silenciar um tipo) estão fora da v1, como o contrato diz; leitor nunca recebe, mesmo promovido depois (só vê o que nascer depois).
7. **WEB (04-T14):** precisa do sino com o contador (`unread-count` a cada 30 s com a aba visível), do painel (lista, "marcar lida", "marcar todas") e do aviso de `overflow`; os textos por `code` ficam na WEB.
