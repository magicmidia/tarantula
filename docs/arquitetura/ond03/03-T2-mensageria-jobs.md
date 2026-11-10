> Parte do [CONTRATO-OND-03](../CONTRATO-OND-03.md) (índice, convenções comuns e estado por tarefa). Um arquivo por tarefa: trilhas paralelas editam arquivos diferentes.

## Mensageria e jobs (03-T2)

Fontes: DEC-023 (NATS JetStream), DEC-070/071 (suspensão e aceite), DEC-082 (evento ≤ 64 KiB), DEC-127 (`async-nats`), T-07/T-08 do roadmap. Código: [`src/bus.rs`](../../../Tarantula-SERVER/src/bus.rs), [`src/outbox.rs`](../../../Tarantula-SERVER/src/outbox.rs), [`src/jobs.rs`](../../../Tarantula-SERVER/src/jobs.rs); migrações [`0090_outbox_inbox.sql`](../../../Tarantula-SERVER/migrations/0090_outbox_inbox.sql) e [`0091_jobs.sql`](../../../Tarantula-SERVER/migrations/0091_jobs.sql). **Não há endpoint HTTP de jobs** (03-T13) e **nenhum dispatcher/consumidor de produção**: esta tarefa entrega o mecanismo e a API Rust interna.

### Configuração (ambiente; nada disto é registrado em log)

| Variável | Efeito |
|---|---|
| `TARANTULA_NATS_URL` | Ausente: o SERVER sobe com `messaging: unavailable` e o trabalho aceito fica pendente. Presente e inválida: o serviço **não sobe**. Formato `nats://host[:porta]` ou `tls://host[:porta]`; sem credenciais, caminho ou consulta na URL; `nats://` (texto claro) só para loopback, outro host exige `tls://`. |
| `TARANTULA_NATS_USER` + `TARANTULA_NATS_PASSWORD_FILE` | Usuário e arquivo com a senha (uma linha). Incompleto: o serviço não sobe. |
| `TARANTULA_NATS_TOKEN_FILE` | Arquivo com o token. Exclusivo com o usuário/senha. |
| `TARANTULA_NATS_CA_FILE` | CA adicional (PEM) para `tls://`. |

**Conta do broker (M4).** A conta NATS do SERVER é **exclusiva dele**: só o SERVER publica em `tarantula.events.>` (e, no futuro, só ele e os consumidores do SERVER leem). Nenhum AGENT, WEB ou ferramenta recebe permissão de publicação nesse prefixo; o AGENT fala com o SERVER por gRPC/mTLS, não pelo NATS. `nats://` em loopback **sem credencial é só para laboratório**: em produção o broker exige usuário/senha ou token (e `tls://`/CA fora do loopback, que o SERVER já impõe). **Dívida:** o SERVER ainda aceita loopback sem credencial em produção; exigir credencial também em loopback é decisão/ajuste futuro.

Arquivo de credencial ilegível, vazio, com controle ou > 1024 caracteres: falha fechada. Arquivos `.creds`/NKey **não são suportados** (exigiriam a crate `nkeys` → `ed25519-dalek`, criptografia nova; voltaria ao responsável). O cliente conecta em segundo plano (`retry_on_initial_connect`): o SERVER sobe e serve com o broker fora, e a entrega retoma sozinha.

### Stream e mensagem

Um stream `TARANTULA_EVENTS` (`File`, 1 réplica, retenção por limites, `discard = new`: stream cheio **recusa** em vez de descartar o antigo, e o evento continua pendente) com subjects `tarantula.events.<organização>.<tipo.do.evento>`. Padrões **provisórios, a medir** (DEC-015: não há estimativa de volume; DEC-127: padrões provisórios configuráveis): 5 GiB, 30 dias, mensagem ≤ 128 KiB, janela de duplicatas de 2 h; nenhum deles é capacidade apresentada. **Stream cheio** (`discard = new`): o broker recusa, o publicador classifica `stream_full` (código do erro de limite do JetStream), o evento fica **pendente** com esse código em `last_error` e a readiness fica `degraded` com `messaging_reason: "stream_full"`. A configuração de um stream que já existe **não é reescrita**, mas é **conferida**: retenção por limites, `discard = new`, janela de duplicatas de 2 h, armazenamento em arquivo e subjects `<prefixo>.>`; qualquer diferença → `stream_misconfigured` (nada é publicado nem consumido nele; readiness `degraded`). Tamanho/idade não entram na conferência (são o que o operador ajusta). O cliente nunca desiste de reconectar (`max_reconnects(None)` fixado explicitamente; o padrão da biblioteca já é ilimitado). A organização do subject (escrito pelo broker) é a que o consumidor usa, nunca um campo do payload.

`Nats-Msg-Id` = `<organização>:<dedupe_key>`: **qualificado**, para que duas organizações com a mesma chave não se suprimam na janela do broker. O consumidor recusa (termina e registra sem o payload) mensagem cujo id não comece pela organização do subject.

### Outbox

`outbox::enqueue(tx, NewEvent)` roda **na transação do domínio e da auditoria**: rollback do domínio não deixa evento; commit o torna durável mesmo com o broker fora. Mesma `(organização, dedupe_key)` é um evento só (`Enqueued::Duplicate`, sem reescrever o primeiro). `event_type`: 1 a 4 tokens `[a-z][a-z0-9_]*` (entra no subject); payload ≤ 64 KiB **na forma em que é enviado** (o `jsonb::text` é um pouco maior que o JSON compacto; a restrição do banco `outbox_payload_size` é a autoridade → `EnqueueError::PayloadTooLarge`). O payload leva identificadores, nunca segredo.

O runtime só tem `SELECT`/`INSERT` (RLS por organização, `FORCE`); **não** tem `UPDATE`/`DELETE`. O publicador, que atravessa organizações, usa rotinas `SECURITY DEFINER` (`outbox_claim`, `outbox_mark_published`, `outbox_mark_retry`, `outbox_purge_published`) admitidas por uma política "dono da tabela" (padrão de `credential_key_check`); o gatilho `outbox_guard` congela identidade e payload, impede alterar o publicado e apagar o pendente.

`Publisher` (tarefa tokio iniciada por `serve` quando há broker): checa a conexão e o stream; **reivindica** um lote (arrenda por 60 s: dois publicadores não pegam o mesmo; um que morre devolve os eventos ao vencer o prazo); envia todos e só então espera os acks; **marca publicado só após o ack**. Falha: motivo em **código** (`broker_unreachable`, `ack_timeout`, `stream_unavailable`, `broker_busy`, `payload_too_large`, `publish_rejected`; nunca o texto do driver), reagendamento com backoff exponencial (1 s base, teto 300 s, jitter 50–100 %, arredondado para cima em segundos) e o evento **continua pendente** (nunca "falho"; DEC-071). Sem conexão não reivindica (não gasta tentativas). Entrega **pelo menos uma vez**: queda entre o ack e a marcação republica, e o broker (janela) e o inbox absorvem. **Ordem não é garantida** entre retentativas: consumidores usam revisão/`attempt`/`fencing_token` do payload, não a ordem de chegada. As marcações (`outbox_mark_published`, `outbox_mark_retry`) **nomeiam a tentativa** recebida na reivindicação e só alteram a linha se `attempts` ainda for esse número: um publicador cujo lease foi retomado por outro erra sem dano. **Limite conhecido:** qualquer chamador das rotinas ainda pode marcar uma linha que não reivindicou, desde que acerte a tentativa; um runtime comprometido pode, portanto, marcar eventos como publicados. Um papel `tarantula_publisher` separado (só ele com `EXECUTE` nas rotinas do outbox) fica como dívida/decisão futura. Manutenção horária: apaga publicados com mais de 7 dias e linhas de inbox com mais de 35 dias; **o piso de 35 dias está na própria rotina SQL** (`inbox_purge` recusa menos), acima da retenção de 30 dias do stream.

### Inbox e consumidor

`inbox(consumidor, message_id)` + efeito **na mesma transação** (`outbox::apply`): reentrega ou duplicata concorrente produz um efeito (`Applied::Duplicate`); falha do handler desfaz a linha e o efeito. O handler roda com o contexto da organização da mensagem, de modo que a RLS limita o que ele toca. `run_consumer` usa consumidor durável, `ack` explícito e **sem limite no broker** (`max_deliver = -1`): o limite de poison é nosso (5 entregas por padrão). Falha antes do limite: `nak` com atraso exponencial; na entrega-limite: linha `failed` com **motivo em código**, evento de auditoria `messaging.message_failed` (ator nulo, admitido por uma política de auditoria de sistema restrita a **duas** ações — `messaging.message_failed` com resultado `failed` e `job.uncertain` com `completed` — na organização do contexto; qualquer ação de pessoa, como `job.accepted`/`job.cancelled`/`job.resolved`, exige o ator) e `term`. Só falha do **handler** conta para poison; banco fora ou erro de infraestrutura volta para a fila. Mensagem de organização inexistente é terminada e registrada sem payload (nada a atribuir).

### Jobs (T-08)

```text
accepted → dispatched → running → completed | failed | uncertain | cancelled
```

Transições legais (13): accepted→{dispatched, cancelled}; dispatched→{running, failed, cancelled}; running→{completed, failed, uncertain, cancelled}; uncertain→{completed, failed, cancelled, accepted}. Qualquer outra é recusada **no código** (condições do `UPDATE`) **e no banco** (`jobs_guard`, também para SQL direto como runtime e para o dono). Estados finais são congelados.

API interna (`jobs::*`, sempre com a transação já no contexto da organização; **não autoriza**: quem chama decide):

| Função | Efeito |
|---|---|
| `accept` | Exige `&Granted` (testemunha de que o chamador passou por `authorization::require`; `Granted::by(&Access)`). Linha durável + auditoria `job.accepted` + evento `job.accepted`, numa transação; devolve o **recibo** (`job_id`, `accepted_at`). Não lê o estado da organização: suspender depois não cancela (DEC-070/071). |
| `dispatch` | `accepted` (ou `dispatched` com lease vencido) → `dispatched`; `fencing_token` + 1; lease de 1 a 3600 s. |
| `start` | Exige token atual, titular e lease **vivo**, sem cancelamento pedido. **Deve suceder antes de tocar o equipamento**: assim um despacho vencido pode ir a outro trabalhador. |
| `progress` | 0–100, nunca para trás; renova o lease. |
| `complete` / `fail` | Códigos curtos (`[a-z][a-z0-9_]{0,47}`), nunca saída do equipamento. `fail` também vale antes do `start`. |
| `mark_uncertain` | O titular não sabe se a ação teve efeito (`running` → `uncertain`). |
| `mark_uncertain_expired` | Supervisor: `running` com lease vencido → `uncertain` (auditoria de sistema). |
| `cancel` | Imediato em `accepted` ou despacho vencido; senão só **pede** (`cancel_requested_at`) e o titular fecha com `confirm_cancel`. Repetir o pedido é inócuo; `uncertain` e finais são recusados. |
| `resolve_uncertain` | **Única** saída de `uncertain`: `Completed`, `Failed`, `Cancelled` ou `Retry` (volta a `accepted`, `attempt` + 1), com nota e `resolved_by` = usuário do contexto (o banco confere). Também exige `&Granted`. `Retry` é recusado se houve pedido de cancelamento **e antes de `retry_not_before`** (o fim do lease sob o qual o job rodava: o titular anterior pode ainda estar agindo; `uncertain_since`/`retry_not_before` gravados pelo banco). Ao reiniciar a tentativa a linha limpa `resolved_by`/`resolved_at`/`resolution_note` (a decisão fica na auditoria `job.resolved`). |

Renovação de lease por SQL direto: o lease só muda com **token novo** (`dispatch`) ou, em `running` com lease **vivo**, para no máximo agora + 3600 s; despacho, lease vencido ou prazo maior são recusados pelo gatilho. O requisito `requested_by` é fixado por política restritiva: nulo ou o próprio usuário do contexto.

#### Autofencing do AGENT (contrato OBRIGATÓRIO)

O fencing do banco só protege o que passa pelo banco; o que o AGENT já está fazendo no equipamento ele mesmo precisa parar. O AGENT (03-T4+) **deve**: (1) chamar `start` e só tocar o equipamento depois de aceito; (2) manter o prazo do lease por um relógio **monotônico local** (nunca pelo relógio de parede) e **abortar** a execução quando `lease − margem` passar sem renovação aceita (`progress` com o mesmo token); (3) tratar token velho ou `StaleLease` como ordem de parar; (4) ao abortar sem saber o resultado, reportar `mark_uncertain`. A margem cobre a latência da renovação e o desvio entre relógios e é configuração do AGENT (padrão a definir com medição). Sem isto o `uncertain` + `retry_not_before` não impede dois executores ao mesmo tempo: eles só garantem que o SERVER não despacha antes do fim do lease.

Fencing: cada chamada do trabalhador leva `(titular, token)`; token ou titular velhos → `StaleLease`; o token só cresce (também entre tentativas), de um em um, só por `dispatch`. Cada transição emite um evento (`job.accepted|dispatched|started|completed|failed|uncertain|cancel_requested|cancelled|resolved`) na mesma transação, com chave `<job>:<evento>:<tentativa>:<token>`. O estado `incerto` nunca é repetido às cegas: nada o despacha, e o banco recusa outra saída.

### Readiness

`/healthz/ready` ganha `messaging`: `ok` (conectado e o último ciclo do publicador funcionou), `degraded` (configurado, mas broker fora ou publicação falhando: o trabalho fica pendente) ou `unavailable` (sem broker configurado). É uma capacidade, não um portão: `status` continua `ready` com o banco no ar. Quando `degraded` e o publicador sabe o motivo, `messaging_reason` traz **um código estático** (`stream_full`, `stream_misconfigured`, `stream_unavailable`, `broker_unreachable`, `ack_timeout`, `broker_busy`, `publish_rejected`, `database_unavailable`); nenhum campo traz endereço. A **idade do evento pendente mais antigo** na readiness fica como dívida (B5).

### Relatório de dependências (P-01, DEC-127)

`async-nats` **0.50.0** (exata; Apache-2.0; ~376 KB), `default-features = false`, features `ring` e `jetstream`. Sem `nkeys` (evita `ed25519-dalek`), `websockets`, `object-store`, `kv`, `nuid`, `service`. Novas no grafo compilado: `portable-atomic` 1.15.0 (Apache-2.0 OR MIT), `serde_nanos` 0.1.4 (MIT OR Apache-2.0), `serde_repr` 0.1.21 (MIT OR Apache-2.0), `tryhard` 0.5.2 (MIT OR Apache-2.0); o resto (`rustls`, `ring`, `tokio-rustls`, `rustls-webpki`, `rustls-native-certs`, `tokio`, `regex`, `time`, `rand`…) já estava no lockfile. Entradas só no `Cargo.lock`, **sem compilar** (inativas): `tokio-websockets` 0.10.1 (MIT) e `webpki-roots` 0.26.11 (CDLA-Permissive-2.0, a mesma licença do `webpki-roots` 1.0.9 já em uso). Nenhuma crate de criptografia nova; nenhuma licença copyleft.

### Provas

Com o PostgreSQL descartável (`TARANTULA_TEST_REQUIRE_DB=1`) e um NATS descartável em loopback (`TARANTULA_TEST_NATS_URL`; o teste de queda também precisa de `TARANTULA_TEST_NATS_CONTAINER`): `--test outbox` (25 testes: transacionalidade, dedupe e tenants, limite de 64 KiB também na forma armazenada, runtime sem UPDATE/DELETE e isolado, congelamento, publicação e marcação só após ack, dedupe do broker, dois publicadores sem repetir, falha → reagendamento com código → recuperação, laço e parada, broker inalcançável sem vazar segredo, **queda do broker com trabalho pendente → retomada após `start`, também com o publicador reiniciado com o broker fora**, readiness, inbox: um efeito com duplicata e concorrência, rollback do handler, isolamento, poison registrado e auditado, consumidor ponta a ponta) e `--test jobs` (16 testes: aceite atômico, validação, ciclo e eventos, as 13 arestas legais, **todas as não legais recusadas por SQL direto como runtime**, fencing com dois trabalhadores, incerto só por resolução atribuída, cancelamento, suspensão da organização, IDOR entre organizações, runtime sem forjar estado/token/lease). Revisão do Sênior (A1–A3, M1–M3, B1/B4/B7/B8): auditoria de ator nulo só para as duas ações, piso de 35 dias do inbox, `requested_by` forjado, marcações com tentativa velha, retry só após o lease, renovação de lease limitada, `stream_full` com a readiness, stream existente diferente, `Event` sem payload no `Debug`. Mutações provadas (desligar a proteção, ver o teste falhar, restaurar), além das listadas abaixo: política de auditoria ampliada, política restritiva de `requested_by`, piso do `inbox_purge`, as duas marcações sem a tentativa, `retry_not_before`, limite de renovação do lease, conferência do stream existente, classificação `stream_full`, marcação do publicador sem a tentativa. As anteriores: `jobs_guard`, política `jobs_scope`, `GRANT INSERT (state, fencing_token)`, `outbox_guard`, `GRANT UPDATE` no outbox, políticas `outbox_scope`/`inbox_scope`, `inbox_message_of_organization`, `outbox_payload_size`, detecção de duplicata do inbox, id da mensagem sem a organização, marcação sem esperar o ack, `fencing_token`/titular fora do `WHERE` e arredondamento do backoff.

### Limites conhecidos e dívidas

- **Não testado**: autenticação do broker (usuário/senha/token) e `tls://` contra um servidor real (só a validação da configuração é testada); `serve` ponta a ponta com `TARANTULA_NATS_URL` (a fiação em `main.rs` foi compilada, não executada); dois SERVERs reais sobre o mesmo banco.
- Nenhum **dispatcher** liga o job `accepted` ao evento publicado nem ao AGENT: `dispatch` é chamado por quem vier (03-T4+/T13). O supervisor que varre leases vencidos (`mark_uncertain_expired`) também não existe ainda.
- A API de jobs **não autoriza** (`authorization::require`, grants de DEC-126.4): o endpoint da 03-T13 precisa exigir a permissão e o contexto de organização/usuário antes de chamá-la.
- `get_or_create_stream` não reescreve a configuração de um stream existente; a mudança de limites exige rotina de manutenção.
- Linhas `failed` do inbox e os eventos publicados não têm leitura/limpeza por interface; a limpeza é automática (7/35 dias) e sem configuração por organização.
- A senha/token é copiada para `String` comuns quando entregue ao cliente (`async-nats` não aceita `Zeroizing`); o arquivo lido fica em `Zeroizing` até esse ponto.
- Dívidas da revisão: papel `tarantula_publisher` separado (M1); credencial obrigatória também em loopback na produção (M4); idade do pendente mais antigo na readiness (B5); autofencing do AGENT é contrato, ainda sem implementação (M2a); `Granted` é testemunha de revisão (um `Access` pode ser montado à mão), não prova.
- O ciclo do publicador mantém o lote inteiro em memória (até 50 eventos de 64 KiB por ciclo, padrão).
