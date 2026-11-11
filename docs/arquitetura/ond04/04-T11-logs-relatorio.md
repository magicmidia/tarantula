> Parte do [CONTRATO-OND-04](../CONTRATO-OND-04.md) (índice, matriz de permissões, regras transversais e perguntas abertas). Um arquivo por tarefa: trilhas paralelas editam arquivos diferentes. **Rascunho (04-T1), corrigido após a revisão do Sênior; implementado na trilha L4 (ver "Implementação e prova" abaixo). Revisão do Sênior recomendada (sanitização, isolamento entre organizações em AGENT compartilhado).**

## Logs do AGENT e relatório de problema (04-T11)

Fontes: DEC-025/030/082/105/129 (P-46), roadmap 3.4 ("logs do AGENT enviados em lote limitado e sanitizado", "polling para 'ao vivo' (2 s)", "pacote de diagnóstico sanitizado… destino webhook opcional"), mockup ("Log do coletor", "Baixar", "Reportar bug"), `Tarantula-AGENT/src/log.rs`. Código novo: `Tarantula-AGENT/src/log_shipper.rs`, migração do AGENT **0020–0024** (`log_ring`; a faixa 0015–0019 é do T6), `Tarantula-SERVER/src/agent_logs.rs` e `problem_reports.rs`, migração `0290_agent_logs.sql`, testes de ambos. **Lacuna do roadmap:** `/problem-reports` não tem tarefa de SERVER própria; fica aqui.

### Log estruturado, não texto livre

O AGENT envia entradas **estruturadas com vocabulário fechado**, nunca a linha de log bruta e nunca saída de equipamento:

```json
{ "ts_unix": 0, "level": "error|warn|info", "component": "session|collector|scheduler|vault|storage|time|package|change",
  "code": "<código estável do catálogo do AGENT>", "organization_id": "<hex>|null",
  "fields": { "<chave do vocabulário>": "<escalar ≤ 64 caracteres>" } }
```

`code` e as chaves de `fields` vêm de um catálogo compilado (`log::Catalog`); código/chave fora dele vira `code = "unknown"` **sem** `fields`. Valores: só escalares curtos de classes permitidas (`asset_id`, `job_id`, números, enum); qualquer valor que case com a varredura de segredos ou contenha controle é **descartado** e contado. Teto por entrada 512 bytes. Entrada de nível do AGENT (`organization_id = null`: partida, tempo, disco) é entregue a **cada organização vinculada**, sem identificadores de outra organização por construção.

### Anel local e envio

- **Anel (AGENT):** tabela `log_ring` em SQLite, no máximo 10 000 entradas e 8 MiB; a mais antiga é sobrescrita (**log pode ser descartado**; resultados, não: DEC-025 continua valendo e o anel é separado do *spool* de resultados). Um contador de `dropped` vai junto no próximo lote, visível na tela.
- **Lote:** `TARANTULA_AGENT_LOG_V1\n` + JSON `{v:1, batch_id, dropped, entries:[…]}`, ≤ 200 entradas **e** ≤ 48 KiB (< 64 KiB, DEC-082), no máximo 1 lote por 21 s no AGENT (200 entradas a cada 21 s ficam abaixo dos 600/min que o SERVER aceita; ver a revisão) e 600 entradas/min por vínculo de organização; excedente é descartado **com contagem**. Envio em quadro de **melhor esforço** (sem repetição durável; perdido não volta; o SERVER é idempotente por `batch_id`). Sem sessão: acumula só no anel.
- **Entrada hostil/volume:** o SERVER revalida o lote inteiro (vocabulário, tamanho, taxa por AGENT, ≤ 200 entradas); lote inválido é recusado e contado (`log_batches_rejected`); reentrega do mesmo `batch_id` não duplica.

### SERVER (migração 0290)

`agent_log_entries` (id, organização, `agent_instance_id`, `received_at` central, `observed_at` (evidência), `level`, `component`, `code`, `fields` jsonb ≤ 512 B, `batch_id`), com FK composta ao vínculo AGENT–organização, RLS `FORCE`, `PTA20`; runtime só `SELECT`; escrita por `agent_log_ingest` (`SECURITY DEFINER`, confere AGENT autenticado × vínculo ativo × `organization_id` da entrada). **Teto por (organização, AGENT): 200 000 linhas** (a mais antiga cai; provisório, contabilizado e visível como `evicted`) e **retenção 30 dias** (P-46) por `received_at`, purga item a item pelo agendador. Organização suspensa: não grava novas; as existentes seguem legíveis conforme DEC-067.

### API (sob `/api/v1/organizations/{o}/`)

| Rota | Capacidade | Efeito |
|---|---|---|
| `GET agents/{id}/logs` | `agent_log.read` | `?level=&component=&code=&since=&until=&after=<cursor>&limit≤200`; ordem por (`received_at`, id); "ao vivo" = `after` do último recebido, a cada 2 s pela WEB; AGENT de outra organização `404` |
| `GET agents/{id}/logs/download` | `agent_log.read` | NDJSON ≤ 10 MiB e ≤ 7 dias por pedido, `Content-Disposition`, **auditado**; excedente ⇒ `413 range_too_large` |
| `POST problem-reports` | `problem_report.create` | gera o pacote de diagnóstico (abaixo); `Idempotency-Key`; `202` + id |
| `GET problem-reports/{id}`, `GET …/{id}/download` | `problem_report.create` (**só os do próprio autor**) ou `problem_report.read_all` (**nova**, A*/A/—/—: Administrador lê os da organização) | estado e arquivo (24 h). `change.manage` não tem relação com relatório de problema e **não** é exigida aqui |
| `GET problem-reports` | idem (autor: os próprios; `problem_report.read_all`: todos) | lista com cursor |

Limite de leitura: 1 consulta/s por sessão e AGENT em *polling* (`429` com `Retry-After`).

### Relatório de problema (pacote de diagnóstico sanitizado)

JSON ≤ 1 MiB `tarantula.problem-report/v1`, gerado do estado **da organização** do contexto: versões do SERVER/AGENT/protocolo, `readiness`/saúde dos componentes, contagens de jobs/alertas por estado, **códigos** de alertas abertos, últimas 200 entradas de log do AGENT escolhido (já sanitizadas), limiares efetivos, a tela e a descrição escritas pelo usuário (≤ 2 000 caracteres, **varredura de segredo**: suspeita ⇒ `400 secret_suspected`, o usuário edita). **Nunca:** configuração de equipamento, comandos, evidência, segredos, certificados, endereços internos de rede dos ativos (só ids), e-mails de outros usuários. Armazenado como artefato com TTL de 24 h (200 pacotes por organização, mais antigo cai); download autenticado e auditado. **Destino webhook opcional:** o relatório escolhe um **canal** `webhook` já existente da organização (T9; a mesma lista de destinos e as mesmas guardas de SSRF/TLS/assinatura) e envia só `{id, resumo, link}`, nunca o pacote. Não existe "Bugtracker" do mockup: a integração com sistema externo é o webhook.

### Matriz (T-04)

| Capacidade | Admin. global | Admin. org. | Operador | Leitor |
|---|---|---|---|---|
| `agent_log.read` | A* | A | A | — |
| `problem_report.create` | A* | A | A | — |
| `problem_report.read_all` (**nova**) | A* | A | — | — |

(Operador e leitor: Pergunta 9, provisório.) Leitura de log pelo global sem vínculo é auditada.

### Auditoria

`agent_logs.downloaded` (AGENT, intervalo, tamanho; sem conteúdo), `problem_report.created|downloaded|sent` (`downloaded` registra se foi o autor ou `read_all`), `agent_log.listed` só para global sem vínculo. Rejeição/descarte de lote e `evicted` ficam em contadores e na tela, não na auditoria de usuário.

### Invariantes de segurança

1. **Isolamento em AGENT compartilhado (DEC-030):** entrada com `organization_id` que o AGENT não serve, ou lote misturando organizações, é recusada; uma organização nunca lê entrada de outra nem identificadores dela.
2. **Sem segredo, sem saída de equipamento:** teste planta senha, *community* SNMP e linha de configuração em cada ponto (campo, mensagem de erro de coleta, saída de comando) e varre anel, lote, tabela, resposta, download e relatório; o teste precisa achar a senha quando plantada de propósito.
3. Limites que descartam têm contador visível (`dropped`, `evicted`, `rejected`).
4. Vocabulário fechado: código desconhecido é `unknown` sem campos.
5. `after`/`since` hostis (fora de faixa, não monotônico) falham fechados sem varredura global.

### Provas exigidas

AGENT: anel limitado (sobrescrita, contador), taxa (excedente descartado e contado), sanitização (cada classe), lote ≤ 48 KiB com 200 entradas de 512 B, sem sessão acumula. SERVER: ingestão idempotente; vínculo/organização cruzados; teto 200 000 e retenção 30 d com relógio injetado; `after` em *polling*; download limites e auditoria; relatório (varredura, TTL, webhook por canal com SSRF herdado); isolamento entre duas organizações no mesmo AGENT; matriz (inclui: Operador autor lê o próprio e `403/404` no de outro; Administrador lê todos). **Mutações:** aceitar `organization_id` não servido; leitura de relatório alheio por quem só tem `problem_report.create`; vocabulário aberto; sanitização desligada; lote sem teto; retenção por `observed_at` (relógio do AGENT); relatório incluindo configuração.

### Riscos

Logs sem durabilidade perdem o motivo de uma falha que ocorreu offline (aceito; o alerta de T8 e o estado do job são a fonte durável); 600 entradas/min × AGENTs de milhares de ativos pode superar o teto de armazenamento: medir; catálogo de `code` do AGENT é contrato e cresce com cada módulo (um teste exige que todo `log::` do AGENT use código do catálogo).

## Implementação e prova (04-T11, Pleno, trilha L4)

Estado: implementado e provado contra o banco descartável do `tools/verificar.py` (resultados abaixo, de 10/11/2026). **A revisão do Sênior (sanitização, isolamento entre organizações em AGENT compartilhado) ainda não foi feita** e é obrigatória antes de dar por pronto; a migração de correção dela é a `0291`. Nada aqui entrega a tela WEB (04-T14) nem o destino webhook (04-T9).

### O que entrou, por arquivo

| Arquivo | Conteúdo |
|---|---|
| `Tarantula-SERVER/crates/contracts/src/agent_log.rs` | **Fonte única** do vocabulário e dos tetos, usada pelo AGENT (antes de gravar e de enviar) e pelo SERVER (ao receber): catálogo de códigos (`CODES`, o nome do evento do `Logger` é o código), vocabulário de chaves (`KEYS`: classe do valor e se identifica algo de uma organização), `sanitize_fields`, `Batch::{encode,decode}` (leitura sem confiança: tamanho, prefixo `TARANTULA_AGENT_LOG_V1\n`, JSON estrito, versão, `batch_id`, ≤ 200 entradas, ≤ 48 KiB, ≤ 512 B por entrada, nível, componente, código, e **organização alheia recusa o lote inteiro**). |
| `Tarantula-SERVER/protocol/agent_session.proto`, `crates/contracts/src/generated/*` | Quadro novo `AgentFrame.log_batch = 60` (`LogBatch{organization_id, payload}`), ainda no protocolo 1.4 (não lançado), **sem resposta** (melhor esforço), exigindo 1.4 negociada. Regenerado por `tools/gen-proto.py generate`; `check` e `agent/proto_in_sync` verdes. |
| `Tarantula-SERVER/migrations/0290_agent_logs.sql` | `agent_log_entries` (imutável, também para o dono; sai só por rotina, com a bandeira de manutenção), `agent_log_batches` (memória do `batch_id`), `agent_log_state` (contadores `dropped`/`rejected_batches`/`evicted` e janela da taxa); RLS `FORCE` (leitura só de administrador/operador da organização ativa, ou global); rotinas `agent_log_ingest`, `agent_log_reject`, `agent_log_purge_targets`, `agent_log_purge_one` (`SECURITY DEFINER`, `search_path` fixo, `PTA20`/`PTA01`). |
| `Tarantula-SERVER/migrations/0292_problem_reports.sql` | `problem_reports` (JSON ≤ 1 MiB, TTL 24 h, 200 por organização, imutável), política de linha (autor lê o próprio; administrador lê todos), `problem_report_create`, `problem_report_purge_expired`. (Extra do bloco; `0291` fica para a revisão.) |
| `Tarantula-SERVER/src/agent_logs.rs`, `agent_logs_api.rs` | Ingestão (revalida o lote, reescreve ao vocabulário, conta a recusa, idempotente) e purga de 30 dias item a item; `GET agents/{id}/logs` (filtros, cursor, polling com `429`) e `…/logs/download` (NDJSON, ≤ 7 dias e 10 MiB, auditado). |
| `Tarantula-SERVER/src/problem_reports.rs`, `problem_reports_api.rs` | Montagem do pacote `tarantula.problem-report/v1` (só o que a pessoa já lê na organização), varredura de segredo do texto, e as 4 rotas (`POST`/`GET` lista, `GET` um, `GET …/download`). |
| `Tarantula-AGENT/migrations/0020_log_ring.sql`, `src/log_shipper.rs` | Anel `log_ring` por organização (10 000 entradas e 8 MiB, sobrescrita contada), taxa (600/min), `sanitize_event`, `LogHub` (fila curta que o `Logger` alimenta), `run_writer` (1 s), `prepare`/`commit_shipped`/`ship` (lote ≤ 200 entradas e 48 KiB, 1 por 10 s). |
| Toques mínimos | `authorization.rs` (3 capacidades no fim de `catalog!`), `roles.rs` (rótulos), `audit_read.rs` (chaves `report_id`, `since_unix_seconds`, `until_unix_seconds`, `via`), `agents.rs` (receber o quadro; `PROTOCOL_*` viram `pub(crate)`), `lib.rs`/`http.rs`, `retention.rs` (a purga entra no fim de `run_cycle_for`), `tests/authorization_matrix.rs` (6 rotas), `tests/fixtures/migrations.sha256`, `admin.openapi.yaml` (6 operações), AGENT `log.rs` (o `Logger` ganha `with_hub`), `session.rs` (`ship` depois dos jobs), `supervisor.rs` (tarefa do escritor), `main.rs` (cria o hub no `run`). `tools/openapi_lint.py`: **uma exceção a mais** na RES-02 (corpo `application/x-ndjson`, como já havia para `text/csv`), fora da lista da trilha, para o download do log. |
| `tests/agent_logs.rs`, `agent_logs_api.rs`, `problem_reports.rs` (SERVER); `tests/log_shipper.rs`, `log_shipper_e2e.rs` (AGENT) | As suítes (abaixo). |

### Decisões que o contrato deixava abertas (o Gerente confirma; as numéricas são provisórias)

1. **O log é por evento do `Logger`, em vocabulário fechado.** O nome do evento é o `code` (63 códigos no catálogo, em 6 dos 8 componentes; `vault` e `change` não têm emissor hoje, `change` é de T6) e as chaves de `fields` são 34. **Não viajam** `path`, `peer`, `message`, `detail`, `error`, `why` (caminho de URL, endereço de equipamento e texto de erro): quem os loga continua gravando na linha local (stderr), mas o campo some do que sobe. `reason` e `cause` só sobem se forem um *token* (`[a-z0-9_]`, ≤ 64); os que hoje carregam `error.to_string()` são descartados e contados. Um teste lê o código-fonte do AGENT e exige que todo `.info/.warn/.error("evento"` esteja no catálogo.
2. **Anel por organização, não um só.** Cada store (SQLite por organização, DEC-030) tem o seu `log_ring`; a entrada de uma organização vai só ao store dela e a **do AGENT (sem organização) é gravada em todos**. O isolamento fica por construção (o lote de B nunca lê linha de A), repetido pelo SERVER (entrada de organização alheia recusa o lote). Um evento de código desconhecido continua roteado à organização que nomeia, sem campos.
3. **Taxa e anel com o relógio de parede do AGENT** (`log_ring_state`), só para a taxa: um relógio que volta abre janela nova e nunca trava o envio. O SERVER repete a taxa com o relógio central (1 lote por 10 s e 600 entradas por minuto por (organização, AGENT); excedente recusado e contado em `rejected_batches`).
4. **"Lote ≤ 48 KiB com 200 entradas de 512 B" não cabe** (200 × 512 B = 100 KiB). O lote é cortado pelo que vier primeiro: 200 entradas ou 48 KiB (com entradas grandes, perto de 100 por lote); o resto fica no anel para o próximo, nada se perde por isso.
5. **Só envia com a 1.4 negociada** (o AGENT só a anuncia com pacote assinado e executor de jobs); sem isso o anel apenas acumula. Mais de 1 024 quadros `LogBatch` por sessão são ignorados.
6. **Relatório guardado em tabela própria** (`problem_reports.content`, `bytea` ≤ 1 MiB), não no armazenamento de artefatos (o contrato dizia "como artefato"): o pacote não é uma representação de configuração e a tabela já dá TTL, teto e política de linha. `202` com `state = ready` (a geração é síncrona e barata). Itens indisponíveis (códigos de alertas abertos, limiares efetivos, T8) entram em `omitted`, nunca ausentes em silêncio. O **destino webhook fica fora** (depende dos canais de T9): registrado como dívida.
7. **Polling**: `after` é a posição opaca; uma resposta que alcançou o fim (sem `next_cursor`) é seguida de `429` com `Retry-After: 1` para a mesma sessão e AGENT no próximo segundo; percorrer páginas cheias nunca é limitado. A ordem é a de recebimento (`id`, que acompanha o `received_at` central); não há "cauda" (mais novos primeiro).
8. **Purga e organização suspensa**: a retenção de 30 dias e a expiração dos relatórios **pulam organização suspensa** (DEC-067: sem trabalho destrutivo), como `purge_deleted_assets`; o que existe segue legível só ao Administrador global. Decisão do Gerente se a retenção de log deve valer também ali.
9. **Auditoria**: `agent_log.listed` (global sem vínculo), `agent_logs.downloaded` (sempre), `problem_report.created`, `problem_report.downloaded` (`via` = `author`/`read_all`). `problem_report.sent` fica com o webhook.
10. **Capacidades**: `agent_log.read` e `problem_report.create` para Administrador da organização e Operador (global sempre), `problem_report.read_all` só para administradores; Leitor nenhuma (Pergunta 9, provisório). O papel também vale na política de linha (um leitor, ou um operador lendo relatório alheio, não vê a linha nem pelo banco).

### Rotas (fonte: `protocol/admin.openapi.yaml`, lint 0)

`GET agents/{a}/logs`, `GET agents/{a}/logs/download`, `POST|GET problem-reports`, `GET problem-reports/{r}`, `GET problem-reports/{r}/download`. Erros próprios: `rate_limited` (`429`), `range_too_large` (`413`), `secret_suspected` (`400`, em `errors.description`).

### Prova (executado em 10/11/2026, `tools/verificar.py`, `TARANTULA_TEST_REQUIRE_DB=1`, banco descartável clonado pelo script)

- `python -X utf8 tools/verificar.py run --afetados` (alvo `C:/tarantula-target-p2b`): `RESUMO: FALHOU | passou 1700, falhou 2, ignorado 0 | puladas 4 em 4 suíte(s) | impedidas 1 | 2303s`. As 2 falhas eram de **fixture temporal dos meus testes**, corrigidas em seguida: (a) `problem_reports` inseria uma linha com `expires_at` igual ao limite do CHECK de 24 h (corrida de microssegundos; agora com folga); (b) o download do log com `until` padrão exclusivo e truncado em segundos não incluía as entradas do segundo corrente: **defeito real do handler**, corrigido (`until` padrão = o próximo segundo). Puladas: `TARANTULA_TEST_SMALL_VOLUME` (3), `schedule_e2e` sem mudança de fuso em 40 dias; impedida: `collector_snmp_real` (snmpd do laboratório pela rede interna do Podman, fora do alcance do host Windows). Esse `--afetados` cobriu as 59 suítes `server/*` compartilhadas e as exclusivas, `contracts` e 45 suítes `agent/*` (inclui os e2e com o SERVER real).
- Depois das correções: `--suites server/agent_logs_api,server/problem_reports,server/agent_logs`: `VERDE | passou 27, falhou 0, ignorado 0`.
- Conjunto final (`agent_logs, agent_logs_api, problem_reports, migrations_checksums, authorization_matrix, roles, authorization, audit_read, retention, contract, agent/log_shipper, agent/log_shipper_e2e, agent/proto_in_sync, agent/artifacts_proto_in_sync, contracts/lib, agent/lib, server/lib`): `passou 614, falhou 1`; a falha foi `retention the_scheduler_applies_the_policy_by_itself_and_stops_when_asked` (`retention.rs:1317`, o arquivo ainda existia no instante da checagem logo após a linha sumir: corrida do próprio teste, anterior a esta trilha), que **passou** no `--afetados` completo e em reexecução isolada (`server/retention`: `VERDE | passou 47`). Não a atribuo a esta mudança, mas fica registrada.
- `python -X utf8 Tarantula-SERVER/tools/openapi_lint.py`: `103 caminhos, 152 operações, 20 regras; Resumo: 0 violação(ões)`; `--autoteste`: OK. `python -X utf8 tools/gen-proto.py generate` e `check`: `OK: bindings == gerados e selos conferem`. `cargo fmt --all` e o clippy do script (`agent,contracts,server`, `-D warnings`): verdes.
- Banco: sempre o descartável do script (clonado do modelo, `TARANTULA_TEST_REQUIRE_DB=1`, 0 ignorados nas suítes desta trilha). O prefixo `tarantula_l4_*` do briefing não foi usado: o script nomeia e apaga os bancos de cada execução; não criei banco, papel ou contêiner à parte.

O que cada suíte prova (cada recusa tem um controle positivo no mesmo cenário):

| Caso | Onde |
|---|---|
| Lote gravado só como vocabulário, com o instante **central** (o do AGENT fica como evidência) e contadores; reenvio do mesmo `batch_id` não duplica nem conta; outro lote após a janela grava | `agent_logs`: `a_batch_is_stored_as_...`, `a_replayed_batch_...` |
| O SERVER saneia de novo: código desconhecido vira `unknown` sem campos, valor fora da classe e chave fora do vocabulário somem; **senha plantada em cada posição não chega a nenhuma linha**, e a mesma varredura **acha** a senha plantada por SQL (não é cega) | `the_server_sanitizes_again_...` |
| Entrada de organização alheia recusa o lote inteiro e é contada; AGENT vinculado só a A escrevendo em B, sessão que não é a corrente e vínculo revogado escrevem nada; organização suspensa não grava e volta ao reativar | `an_entry_of_another_organization_...`, `an_agent_writes_only_...`, `a_suspended_organization_...` |
| Lote malformado (acima de 200, prefixo, 48 KiB, versão): recusado e contado, nada guardado | `a_malformed_batch_...` |
| Taxa: 1 lote por 10 s (recusa contada, depois da janela grava) e 600 entradas/min | `the_rate_is_one_batch_...` |
| Teto de 200 000: as 10 mais antigas caem e `evicted` conta | `the_ceiling_drops_the_oldest_...` |
| Retenção de 30 dias pelo instante central (linha velha pelo relógio do AGENT mas nova no SERVER fica; a inversa cai), item a item (uma organização com falha injetada não para as outras e o contador acusa; com a falha removida ela purga), lote órfão antigo some, organização suspensa intocada | `retention_is_thirty_days_...` |
| Imutável (UPDATE e DELETE solto, `42501`, dono incluso); runtime só lê; política de linha deixa entrar só administrador/operador da organização ativa (leitor, outra organização, suspensa: 0 linhas) | `a_row_is_immutable_...`, `row_security_lets_in_...` |
| Rotas: papéis, `401`/`404`/`403` antes de `400`; AGENT de outra organização `404`; AGENT compartilhado mostra a cada organização só as linhas dela; filtros, cursor, polling `429` + `Retry-After` e novo registro visto no poll seguinte; `after`/`since`/`until` hostis `400` (e `after` além do fim = página vazia); download NDJSON, 7 dias exatos aceitos e 7 dias + 1 s `413`, > 10 MiB `413`, auditoria sem conteúdo; suspensa | `agent_logs_api.rs` |
| Relatório: idempotência (mesma chave = mesmo relatório, outro conteúdo `409`, sem chave `400`); texto com segredo `400 secret_suspected` sem eco e nada gravado; pacote com as 200 entradas mais novas, contagens, `omitted`, e **varredura** (senha de um job, login de outro usuário, endereço, *hash*) que não acha nada (e acha a senha no job plantado); AGENT de outra organização `404`; autor lê o próprio e operador nunca o alheio (`404`), administrador lê todos, leitor nada; auditoria com `via`; TTL de 24 h, teto de 200 (o mais antigo cai), organização suspensa não gera; imutável, política de linha repete a API | `problem_reports.rs` |
| Matriz T-04: 6 rotas × 7 papéis × 6 condições (cada pessoa é a autora do relatório que pede) | `authorization_matrix.rs` |
| AGENT: anel limitado (10 000, sobrescrita contada em `dropped`), taxa (600/min, excedente contado, janela nova aceita), **segredo plantado não chega ao anel nem ao lote** (e a varredura acha o segredo na linha local, onde ele fica), isolamento por organização, lote ≤ 200/48 KiB com o resto para o próximo, 1 lote por 10 s com perdas ocorridas durante o envio preservadas, sem sessão acumula, catálogo × código-fonte | `tests/log_shipper.rs` |
| Ponta a ponta com o SERVER real e AGENT compartilhado por duas organizações: o log sai do `Logger`, passa pelo anel, vai no quadro, chega só ao vocabulário, cada organização recebe só o dela e o do AGENT, o anel esvazia | `tests/log_shipper_e2e.rs` |

### Mutações (8; uma proteção por vez, suíte da área, restauração conferida por hash)

Quebra de uma proteção por vez, suíte da área, arquivo restaurado e conferido por hash (o script imprime `restored: True` em todas). As 8 morreram na primeira tentativa.

| # | Mutação | Resultado |
|---|---|---|
| 1 | contratos: aceitar entrada de `organization_id` não servido | morta (`contracts/lib::a_hostile_batch_is_refused_as_a_whole`, `agent_logs::an_entry_of_another_organization_...`) |
| 2 | contratos: vocabulário aberto (código desconhecido passa com os campos) | morta (`contracts/lib::the_server_rewrites_...`, `agent_logs::the_server_sanitizes_again_...`) |
| 3 | AGENT: sanitização desligada (campos crus no anel) | morta (`log_shipper::a_planted_secret_never_reaches_...`) |
| 4 | AGENT: entrada de uma organização entregue a todas | morta (`log_shipper::an_organization_ships_only_its_own_...`: o próprio decode do SERVER recusa por `ForeignOrganization`) |
| 5 | SQL: retenção por `observed_at` (relógio do AGENT) | morta (`agent_logs::retention_is_thirty_days_...`) |
| 6 | SQL: reenvio do mesmo `batch_id` não é reconhecido | morta (`agent_logs::a_replayed_batch_...`) |
| 7 | SQL: política de linha deixa o Leitor ler o log | morta (`agent_logs::row_security_lets_in_...`) |
| 8 | `role_rule`: Operador com `problem_report.read_all` | morta (`authorization_matrix::the_central_decision_...`, 4 células); a leitura de relatório alheio pela rota **não** a pega sozinha porque a política de linha do banco ainda esconde a linha (redundância deliberada: a rota filtra por autor e o banco repete; cada camada tem teste próprio, a do banco em `problem_reports::a_report_is_immutable_...`) |

Sem mutação (cobertos por teste, não quebrados de propósito): teto de 200 000 (provado por contagem e por qual linha cai), teto de 200 relatórios, TTL de 24 h, varredura de segredo do texto do relatório (unitário e rota), limite de 10 MiB/7 dias do download e o `429` do polling.

### Não provado e dívidas

- **Revisão do Sênior** pendente (sanitização, isolamento em AGENT compartilhado, migrações/RLS). A `0291` está reservada.
- **Destino webhook do relatório** (e a auditoria `problem_report.sent`): depende dos canais de T9; nada foi feito. A tela WEB (04-T14) não existe.
- **Códigos de alertas abertos e limiares efetivos** (T8) não estão no pacote (`omitted`).
- A sanitização é **melhor esforço em camadas** (vocabulário fechado, classe do valor, palavras de segredo): um valor em *token* minúsculo que for um segredo digitado por quem emite o evento passaria; o que protege é que nenhum emissor atual passa texto livre como valor e o teste do catálogo falha com evento novo fora do vocabulário. Nenhuma varredura detecta um segredo desconhecido.
- O vocabulário perde campos úteis (caminho, par, motivo em texto): é o preço de não sair texto livre; um código novo ou uma chave nova entram em `agent_log.rs` junto com o módulo que os emite.
- As contagens de valores descartados e de entradas perdidas antes do anel (`LogHub::values_discarded`/`lost`) são locais ao processo e **não sobem** ao SERVER (só `dropped`, `rejected_batches`, `evicted`).
- Sem "cauda" (mais novas primeiro) nem filtro por texto; a tela precisará de `since` ou de um parâmetro novo.
- **Não medido**: 600 entradas/min × AGENTs de milhares de ativos contra o teto de 200 000 por (organização, AGENT) e o custo de uma transação por lote (DEC-015: valores provisórios, não capacidade). A ordem por `id` assume que `id` acompanha `received_at` dentro de um (organização, AGENT) (uma sessão por vez por identidade, DEC-124).
- Não exercitado: Windows como serviço (o `Logger` e o anel são os mesmos, mas só rodou em Windows de desenvolvimento), execução em equipamento real e qualquer E3 (nada aqui declara compatibilidade).
- O AGENT só envia com a 1.4 (pacote assinado + jobs); um AGENT 1.3 acumula no anel e não entrega (anel limitado: perde o mais antigo, contado).

### Revisão do Sênior (migração 0291)

Achados do Sênior sobre a trilha L4, corrigidos na trilha L4b (migração `0291_agent_logs_review.sql`; a `0290` e a `0292` seguem imutáveis). Cada correção tem teste que falha sem ela (mutações abaixo).

| # | Achado | Correção |
|---|---|---|
| 1 (alta) | Evento sem `organization` virava entrada "do AGENT" e ia ao anel de TODAS as organizações de um AGENT compartilhado (emissores de coleta em `telnet.rs` e `rest.rs` não passavam a organização) | `CODES` ganhou o **escopo** por código (`Agent` \| `Organization`, 29 de 63 são de organização). `sanitize_event` **descarta e conta** (`LogHub::lost`) código de organização sem `organization` válida; código do AGENT ignora qualquer `organization` recebida (vai a todos, sem identificador). `Batch::decode` do SERVER recusa o lote inteiro (`missing_organization`, contado em `rejected_batches`). Os 5 emissores de coleta não repetem o campo: `Logger::scoped(organização)` (usado em `jobs.rs` no `Task.log`) acrescenta a organização a todo evento que não a nomeia (também na linha local). Exemplo do teste `storage_purged` corrigido para um código do AGENT (`storage_paused`) |
| 2 | Laço da purga repetia só pelas entradas: lotes órfãos (limite 1 000 por chamada) ficavam | `agent_log_purge_one` devolve `(r_entries, r_batches)`; o laço repete enquanto qualquer um bater no limite; `PurgeReport.batches_removed` |
| 3 | AGENT enviava até 200 entradas a cada 10 s (1 200/min) contra os 600/min do SERVER: o excesso era recusado depois de o AGENT apagar o anel | Escolhida a opção mais simples: o AGENT espera **21 s** entre lotes (`SHIP_INTERVAL_SECONDS`, contrato compartilhado: 200 × 60/21 = 571/min < 600, folga de ~3 s na janela do SERVER contra a latência). Afirmação de compilação `const _: () = assert!(...)` liga os dois números. O SERVER não mudou (10 s e 600/min) |
| 4/5 | Sem guarda de `TRUNCATE`; `agent_log_purge_targets` varria `agent_log_entries` | Gatilhos `BEFORE TRUNCATE ... FOR EACH STATEMENT` nas três tabelas (padrão de `0260_alerts.sql`); `purge_targets` só pelos lotes (`agent_log_batches_by_age`; toda entrada velha implica lote velho, mesmo `received_at`) |
| 6 | `"readiness": {"database":"ok"}` era constante | Removido do pacote; `readiness` entra em `omitted` (`not_available`): o SERVER não tem leitura medida para pôr ali |
| 7 | Perdas silenciosas | Entrada cuja `organization` não corresponde a nenhum store do AGENT conta em `LogHub::lost`; o primeiro quadro `LogBatch` acima de `MAX_LOG_FRAMES` (1 024) da sessão é contado como lote recusado (`agent_logs::count_rejected`), **uma vez** (contar cada um custaria a transação por quadro que o teto existe para evitar; os demais seguem ignorados) |
| 8 | Limite de polling só com `after` | Vale também para a primeira página (sem `after`), como o contrato: 1 consulta/s por sessão e AGENT que "alcançou o fim"; percorrer páginas cheias continua livre |

**Provado (executado, 11/11/2026, `tools/verificar.py`, banco descartável do script):** isolamento com o `TelnetTransport` real e `Logger::scoped` (B não recebe nada de A; logger sem organização não entrega a ninguém e conta); varredura do código-fonte exigindo `"organization"` em todo emissor de código de escopo de organização (com controle positivo e negativo da própria varredura) e que `jobs.rs` usa o logger com escopo; lote com código de organização sem organização recusado e contado no SERVER, com controle positivo; purga de 2 500 lotes órfãos num ciclo; `TRUNCATE` recusado (`42501`) nas três tabelas, para o dono; `purge_targets` sem `agent_log_entries` no corpo; anel cheio (10 000 entradas) escoado em 50 lotes, ciclo virtual de 1 s, **sem nenhuma recusa** no limitador real do SERVER (`agent_logs::ingest` e o PostgreSQL; relógios virtuais: o instante do AGENT entra em `prepare` e os selos do limitador são recuados pelo tempo virtual entre envios); relatório sem `readiness` constante; polling sem `after` com `429`.

**Não provado / dívidas:**
- O contador de quadros acima do teto não tem teste de ponta a ponta (exigiria quadros crus numa sessão gRPC): a decisão é uma função pura testada em unidade (`log_frame_verdict`) e a contagem usa a mesma rotina de lote recusado, que o teste de lote malformado cobre.
- O escoamento a 571/min é menor que a entrada máxima do anel (600/min): sob entrada sustentada no teto o anel enche em horas e sobrescreve o mais antigo, contado em `dropped` (comportamento já aceito: log pode ser descartado).
- A prova de escoamento usa relógios virtuais (17 min reais); a latência de rede real e o salto de relógio do SERVER não foram medidos.
- Item 9 (dívida): `count(*)`/`sum(size)` de `log_ring` a cada `append`; guardar os totais em `log_ring_state` quando a taxa de escrita justificar. Item 10 (dívida): o teto de 8 MiB do anel é inalcançável com o teto de 10 000 entradas de no máximo 512 B (5 MiB); fica como segunda barreira. Escala (milhares de ativos × 600/min × teto de 200 000) segue **não medida** (DEC-015).
- Um evento de código **desconhecido** sem organização continua entregue a todas como `unknown` sem campos (não revela identificador; a varredura do catálogo falha com evento novo fora dele).
- A purga de 30 dias continua pulando organização suspensa (decisão do Gerente, DEC-067).

