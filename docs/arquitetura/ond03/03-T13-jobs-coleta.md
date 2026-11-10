> Parte do [CONTRATO-OND-03](../CONTRATO-OND-03.md) (índice, convenções comuns e estado por tarefa). Um arquivo por tarefa: trilhas paralelas editam arquivos diferentes.

## Jobs e coleta (03-T13)

Fontes: [DECISOES](../../DECISOES.md) DEC-014, 015, 025, 036, 038, 067, 070, 071, 074, 124, 126 (#4), 127; [ARQUITETURA](../ARQUITETURA.md). Código: SERVER [`src/collections_api.rs`](../../../Tarantula-SERVER/src/collections_api.rs) (aceite, leitura, cancelamento), [`src/dispatch.rs`](../../../Tarantula-SERVER/src/dispatch.rs) (despacho por lease e fencing, encerramento, supervisor), migração [`0160_collection_jobs.sql`](../../../Tarantula-SERVER/migrations/0160_collection_jobs.sql), protocolo 1.4 em [`protocol/agent_session.proto`](../../../Tarantula-SERVER/protocol/agent_session.proto) (gerado de novo) e `protocol/admin.openapi.yaml`; AGENT [`src/jobs.rs`](../../../Tarantula-AGENT/src/jobs.rs), migração `0012_agent_jobs.sql`, ligações mínimas em `session.rs`, `runtime.rs`, `supervisor.rs`, `credential_bundle.rs`. Provas: `Tarantula-SERVER/tests/collections_api.rs`, `tests/dispatch.rs`, `Tarantula-AGENT/tests/jobs_e2e.rs` (SERVER real, AGENT real, PostgreSQL descartável, simuladores do laboratório).

### Decisões de desenho

- **D1. Atribuição ativo↔AGENT sem tabela nova.** O AGENT só recebe job de ativo que **serve agora**: agenda de status ativa e não vencida, identidade e vínculo ativos, organização ativa e ativo utilizável (`agent_serves_asset`, a mesma base do pacote de operação da 02-T13). A dívida "capacidade própria de atribuição" (B8) continua aberta.
- **D2. A validade do job é do SERVER.** É o fim da janela do grant (`authorized_until`, relógio do banco). O AGENT confere a sua própria visão (tempo comprovado, pacote) **antes** de abrir o soquete, mas nunca amplia o que o SERVER autorizou.
- **Sessão curta, despacho por puxada.** O despacho não abre canal novo: roda dentro da sessão de sincronização (1.4, aditivo). O AGENT pergunta (`JobPoll`), recebe `JobAssignment` (ativo, endereço, modelo canônico, fluxo, âncora TLS **do ativo** (vazia se o ativo não tem âncora aprovada), `fencing_token`, validade; a porta é a do modelo ou o padrão do protocolo, escolhida pelo AGENT) e responde `JobStart`/`JobProgress`/`JobFinish`; pedidos de ticket de artefato e de credencial viajam no mesmo canal. Teto de `MAX_JOB_FRAMES` (4 096) quadros de job por sessão.

### API (OpenAPI; lint sem violações)

| Operação | Regra |
|---|---|
| `POST /organizations/{o}/collections` | `Idempotency-Key` obrigatório; corpo estrito (`model_sha256`, `flow`, `asset_id` **ou** `filter{site_id,tag,status,asset_ids}`; **sem** porta e **sem** âncora TLS: um corpo que traga qualquer das duas é recusado); `202` só depois de o pedido, os jobs, a auditoria e os eventos `job.accepted` estarem na **mesma transação** (DEC-071); repetir a chave e o corpo devolve o mesmo recibo, **mesmo depois de o grant vencer** (a repetição de um pedido já aceito não cria nada; a decisão de leitura `CollectionRead` precede a de `CollectionRun`) |
| `GET /organizations/{o}/collections` e `/{c}` | pedidos com estado e andamento de cada job; para job que não foi entregue, o **motivo da espera** (`organization_suspended`, `asset_unavailable`, `no_agent_assigned`, `agent_offline`, `awaiting_agent`) |
| `POST /organizations/{o}/collections/{c}/cancel` | quem pediu ou quem tem `PolicyManage`; cancela o que não começou e pede ao AGENT que pare o que roda; repetir é inofensivo |
| `GET`/`PUT`/`DELETE /organizations/{o}/assets/{a}/rest-trust` | **âncora TLS do ativo REST** (pino SHA-256 do certificado; nenhuma CA é confiada): só administrador (`HostKeyRead`/`HostKeyManage`, a mesma decisão das chaves SSH), `Idempotency-Key`, `If-Match` para trocar ou aprovar de novo (`428`/`412`), auditoria `asset.rest_trust.updated` / `.revoked`. Presa ao endereço de gestão em que foi aprovada |

Códigos de erro estáveis: `model_not_found`, `model_invalid`, `flow_not_collectable`, `no_collect_flow`, `transport_unsupported`, `telnet_not_enabled`, `no_assets_match`, `batch_too_large`, `asset_unavailable`, `collection_in_progress`, `nothing_to_collect`, `too_many_open_jobs`. Limites **provisórios** (DEC-015/127, nenhuma capacidade afirmada): 200 ativos por pedido, 1 000 jobs abertos por organização, 16 KiB de corpo, página de 25 (máximo 100). Capacidade nova de leitura: `Capability::CollectionRead` (a 03-T13 levou `Capability::ALL` de 30 a 31; hoje são 33, as outras duas vêm de outras trilhas; a revisão não criou capacidade: a âncora usa `HostKeyRead`/`HostKeyManage`).

### Autorização

`CollectionRun` exige **grant com escopo e validade para todos os papéis** (DEC-126 #4), inclusive Administrador global e da organização. A decisão é por ativo; se um ativo do lote não está coberto, **o pedido inteiro é recusado** (sem aceite parcial). Os **ativos são travados antes de qualquer decisão** (`FOR NO KEY UPDATE`, por `id`, na própria leitura dos candidatos: site, etiquetas e endereço não mudam entre a decisão e o commit; quem move o ativo espera, ou nós esperamos e lemos o site novo) e o grant é decidido de novo **por ativo** sobre a linha travada; a trava do grant vem depois (ordem fixa). Organização suspensa não aceita trabalho (`403`), mas suspender depois nunca cancela o que foi aceito (DEC-070/071).

### Banco (migração 0160)

- `jobs` ganha `asset_id`, `collection_id`, `agent_instance_id`, `authorized_until`, `grant_id`, `closed_reason`; o gatilho `jobs_collection_guard` torna imutáveis ativo, pedido, validade e grant, e só deixa o AGENT mudar na entrega (portador = hexadecimal do AGENT, ficha +1). Índice único: **uma coleta aberta por ativo**. `collection_requests` (RLS FORCE, congelada após inserir).
- Rotinas `SECURITY DEFINER` com `search_path` fixo e elevação restrita à transação: `agent_job_session` (sessão e vínculo correntes), `agent_serves_asset`, `dispatch_candidates` (`FOR UPDATE SKIP LOCKED`, `authorized_until > now`, nunca `uncertain`), `dispatch_model`, `job_wait_reason`, `expired_collection_jobs` e `issue_job_artifact_ticket` (PTA29: unidade, ativo, AGENT, estado `running`, `fencing_token` e lease **vigentes**; a organização não precisa estar ativa).
- Auditoria de sistema (`actor` nulo) só para `job.expired` e `job.stale_report`.
- `config_collections` ganha `observed_skewed` e o gatilho `config_collections_job_guard` (PTA28): o relatório tem de ser do ativo do job, do AGENT da lease e da tentativa corrente (`<job>:<tentativa>`).

### Execução e encerramento

- **Fencing.** Toda chamada nomeia (job, ficha); portador ou ficha que não são os correntes respondem `Stale` e o AGENT para. O resultado de lease antiga é recusado e deixa `job.stale_report`.
- **No máximo uma vez, visível.** Job iniciado cuja lease acaba vira `uncertain` pelo supervisor e **nunca** é redespachado; só uma pessoa decide (`resolve_uncertain`, nova tentativa). Job entregue e não iniciado é entregue de novo quando a lease acaba. Ao reiniciar, o AGENT marca como incertos os jobs `started` que um processo morto deixou.
- **Autocerca no AGENT.** Prazo monotônico (`lease − margem`) que só as renovações do SERVER movem: AGENT sem contato para por conta própria antes de o SERVER poder redespachar.
- **Resultado** entra pela ingestão da 03-T12 na **mesma transação** que fecha o job, depois do commit dos artefatos (`Pending` enquanto faltarem; nada é escrito). Falha de coleta (autenticação, disco cheio, artefato corrompido) fecha o job como falha e marca o ativo `collection_failed`; nunca vira sucesso.
- **Relógio atrasado** (`observed_skewed`): o instante informado só vale se não for anterior à entrega menos a tolerância (300 s); senão o relatório é ordenado pela chegada e a linha avisa.
- **AGENT.** `JobSync::drive` na sessão: recuperar, descarregar (renovar, tickets, enviar, encerrar), renovar o que roda, puxar e iniciar. Antes de abrir o soquete: juiz da autorização (validade do job pela hora comprovada), `PackageView::authorize` e `transport_policy` do pacote, hash do modelo e coerência fluxo/transporte; a credencial vem do cofre da organização (pedida ao SERVER só se faltar); a chave de host aprovada vem do pacote; REST fixa o certificado e usa a `TimeSource` do AGENT. Código de falha fechado: nenhum texto do equipamento vira motivo. Conteúdo do equipamento é dado.

### Decisões de segurança para a revisão do Sênior

1. A autorização é **por ativo** e **para todos os papéis**; recusa tudo se um ativo não estiver coberto. A janela do grant vira `authorized_until` e é imutável no banco.
2. O despacho só entrega ativo que o AGENT serve agora (atribuição derivada do pacote); sem isso o job espera com motivo visível.
3. **Portador sempre da sessão autenticada**, nunca um campo do quadro; ficha de fencing em toda chamada, conferida de novo no banco para o ticket de artefato (o ativo vem do job, não do AGENT).
4. Job iniciado nunca é redespachado; incerto só por decisão humana, como **nova tentativa**.
5. O relatório é do ativo, do AGENT e da tentativa do job (gatilho no banco e checagem em Rust, duas camadas).
6. Suspender a organização não cancela o aceito; ela só deixa de **aceitar** e de **entregar** o que não saiu (pacote vazio). Validade original preservada.
7. Cancelar é idempotente e restrito (quem pediu ou gestor de política); o AGENT fecha como cancelado.
8. O AGENT consulta pacote, política de transporte e autorização **antes** de conectar; Telnet só com os dois interruptores; sem tempo comprovado não inicia.
9. Nenhum segredo em log, argv, auditoria, linha local ou resposta (teste de vazamento de ponta a ponta).
10. O gatilho `jobs_collection_guard` impede que a conta do runtime (e, provado, o proprietário do schema) reescreva ativo, validade ou grant de um job aceito.
11. (Revisão) A âncora TLS do REST é dado do ativo, definido só por administrador e presa ao endereço; um pedido não a traz e a troca de endereço a revoga.
12. (Revisão) Um job nunca começa depois da autorização com que foi aceito (SERVER e AGENT, duas camadas no banco).
13. (Revisão) O relatório tardio só é aceito do mesmo AGENT com a mesma ficha, para job incerto nunca redespachado; nada roda de novo.
14. (Revisão) Um job em execução tem teto de duração e um relatório que nunca será aceito fecha o job como falha certa.

Contagem: 14 decisões (10 da entrega + 4 da revisão).

### Revisão do Sênior (migração 0161)

A 0160 é imutável; o que segue está em `0161_collection_jobs_review.sql`, `src/rest_trust.rs`, `src/dispatch.rs`, `src/collections_api.rs`, `src/jobs.rs` e, no AGENT, `src/jobs.rs`, `src/artifact_store.rs`, `src/supervisor.rs`.

| Item | Decisão e prova |
|---|---|
| A1 (alta) | A âncora TLS do REST é **dado do ativo**, definido só por administrador (`PUT/GET/DELETE .../rest-trust`, tabela `asset_rest_trust` com RLS FORCE, presa ao `management_ip` aprovado). `dispatch_candidates` entrega ao AGENT a âncora do ativo (aprovada **e** do endereço atual) ou nada; sem âncora o job REST **falha cedo** com `rest_trust_missing`, nunca "qualquer certificado". Mudar `assets.management_ip` (quem editar o ativo: operador, importação, console) **revoga** a âncora por gatilho do proprietário (`asset.rest_trust.revoked`); o administrador aprova de novo. A porta deixa de vir do pedido (modelo ou padrão). Testes: o cenário do Sênior (operador troca o IP, não consegue levar pino próprio, a credencial **não sai**), âncora revogada ou de outro endereço não é entregue, e o AGENT real recusa sem âncora e com pino errado. |
| M1 | `authorized_until` impede o **início**: o `UPDATE` de `Start` exige a validade (`Expired`) e o gatilho `jobs_collection_guard` recusa `running` depois dela (até para o proprietário); o AGENT julga a autorização **de novo** logo antes do `JobStart`. |
| M2 | `expired_collection_jobs` lista o job entregue com cancelamento pedido e lease vencida (`cancel_unanswered`); o supervisor o fecha como `cancelled` (`closed_reason`). Job `running` nessa situação continua indo a `uncertain`. |
| M3 | TOCTOU: os ativos são travados na leitura dos candidatos e o grant é decidido por ativo com a linha travada (teste de corrida: o administrador move o ativo de site com o pedido esperando; por `asset_id` e por filtro). |
| M4 | Opção (b): o relatório **tardio do MESMO AGENT, com a ficha de fencing corrente**, para job `uncertain` **que nunca foi redespachado**, é aceito e fecha o job (`accept_late_job_report`, rotina do proprietário que o gatilho `jobs_guard` reconhece por ajuste local à transação; nenhuma pessoa é registrada; auditoria `job.late_report`); o bilhete de artefato do job incerto é emitido ao mesmo AGENT/ficha e a renovação responde "OK, sem lease" (`lease_seconds = 0`). Outro AGENT, outra ficha, decisão humana já tomada ou nova tentativa já entregue: `Stale`. At-most-once preservado: nada roda de novo. No AGENT, `JobConfig::sync_interval` (o do laço): lease menor que intervalo + margem **recusa o job** (`sync_interval_exceeds_lease`, nada tocado, registro em log). Teste: SERVER ausente por mais que a lease, o resultado é entregue uma vez. |
| M5 | Esclarecimento de DEC-025 para jobs (a DEC é do Gerente): artefato `pending` de job que o SERVER já fechou (`reported`, ou `stopped` = "a lease não é sua"/relatório recusado) **não é resultado pendente de sincronização**: o job é o registro. O AGENT os apaga **depois** do reconhecimento (e de novo ao reiniciar: `release_closed` na sessão); cópias parciais de uma coleta que falhou na gravação saem na hora (nenhum relatório as nomeia). Nunca antes do reconhecimento; `committed` não é tocado (retenção local). Teste: três jobs cancelados depois da coleta, nada pendente e nenhum arquivo no disco. |
| M6 | Relatório recusado de forma **definitiva** (parse, ativo/tentativa/job que não conferem, PTA25/27/28, artefato liberado) com resultado `completed`/`failed`: o job fecha `failed` / `report_rejected` em transação nova (a lease continua conferida). Teto de duração de um job em execução: `tarantula.max_collection_job_seconds()` = **3 600 s, provisório**; o gatilho recusa renovar a lease depois dele (uma lease `Pending` eterna não se renova além do teto) e o supervisor torna o job `uncertain` (`max_duration`; a nova tentativa espera a lease). |
| B1 | Gatilho de imutabilidade provado também com o **proprietário do schema** (`the_guard_of_a_job_holds_even_against_the_owner_of_the_schema`). |
| B2 | Varredura de vazamento: o teste de ponta a ponta varre **fatos, coletas, versões, ativos de fato e metadados** no SERVER e o **conteúdo** dos três artefatos no AGENT (nenhum guarda a senha que o equipamento imprimiu). |
| B3 | `job.stale_report` só se o job existe **e é do AGENT da sessão**; `job_id` com mais de 64 caracteres é `Rejected` em todos os quadros. |
| B4 | A junção do resultado de um job exige também `job_id` e `asset_id`. |
| B5 | Resolvido em A/M1: repetir a mesma `Idempotency-Key` devolve o recibo mesmo com grant vencido. |
| B6 | Só o índice único de coleta aberta vira `409 collection_in_progress` (`JobError::Conflict`); outras falhas do `INSERT` viram `503`/`Invalid`. |
| B7 | Teto de 1 000 serializado por uma trava consultiva por organização (teste com duas requisições concorrentes no teto: uma entra, uma é `409`). |
| B8 | O supervisor registra o erro de cada job e segue para o próximo; só falha a passada que não consegue listar o que venceu. |
| B9 | Chaves de assinatura que não verificam credenciais no AGENT têm erro e código de saída próprios (`PackageKeys`, 3: configuração inválida), não o da fonte de tempo. |
| B10 | `Capability::ALL` = 33 (não 31) e as contagens acima. |
| B11 | `dispatch_candidates` lê a atribuição em **uma** consulta (sem `agent_serves_asset` por linha), `job_wait_reason` é uma consulta, índices `jobs_open_authorization` e `jobs_running_since`. Volume medido (não afirmado), PostgreSQL 18.6 do laboratório, Windows 11: cinco pedidos de 200 ativos (1 000 jobs abertos) aceitos em ~0,5 s cada, leitura de um pedido de 200 jobs em ~45 ms, uma consulta de despacho com 1 000 jobs abertos em ~20 ms (teste `a_thousand_open_jobs_...`, `-- --nocapture`). |
| B12 | `dispatch.rs` usa `tarantula_device_model::{hex, decode_sha256}`; os quatro ramos do teto de quadros viraram um. |
| B13 | Dívida: não há ligação ativo→modelo (o pedido nomeia o modelo) nem porta por ativo; a ligação ativo→modelo é decisão futura. |

**Risco residual registrado (Telnet).** O Telnet não autentica o servidor **por desenho** (DEC-038: desligado por padrão, habilitado por organização e por ativo): quem muda o endereço de um ativo com Telnet habilitado recebe a credencial da conexão. Mudar o endereço não é bloqueado nem revoga nada (não há âncora a revogar); o limite é a dupla chave de habilitação, a permissão de editar o ativo e a trilha de auditoria. Para SSH vale a chave de host aprovada; para REST, a âncora acima.

**Mutações da revisão** (uma proteção quebrada por vez, os testes de `dispatch` e `collections_api` rodados, o defeito desfeito; 13 mutações, todas mortas): âncora entregue para outro endereço (A1), depois de revogada (A1) e sem revogação por troca de endereço (A1); gatilho que deixa iniciar depois da autorização e `Start` que não olha a validade (M1); cancelamento sem resposta nunca fechado (M2); ativos sem trava, por id e por filtro (M3); relatório tardio de outro AGENT e de outra ficha (M4); lease renovada além do teto e supervisor que ignora o teto (M6); relatório recusado que deixa o job rodando (M6).

### Provas

`tests/collections_api.rs` (aceite, idempotência, grant por ativo, lote, limites, suspensão, cancelamento, isolamento), `tests/dispatch.rs` (atribuição, fencing, at-most-once, ticket, relatório, relógio) e `tests/jobs_e2e.rs` (SSH e REST de laboratório, autenticação errada e credencial ausente, SERVER ausente, AGENT calado, reinício, lease perdida, cancelamento, suspensão, duas organizações, disco cheio, artefato corrompido, pacote e autorização, vazamento). Mutações dirigidas às proteções acima são listadas no relatório da entrega.

### Limites e dívidas

- Valores provisórios: lease 120 s, 8 ofertas por consulta, tolerância 300 s, 200 ativos por pedido, 1 000 jobs abertos.
- Não há ligação ativo→modelo: o pedido nomeia o modelo (`model_sha256`) e não há porta por ativo (a do modelo ou o padrão). A âncora TLS do REST já é do ativo (revisão). A ligação ativo→modelo é decisão futura.
- Teto de 3 600 s de duração de um job em execução e o intervalo de sincronização do AGENT contra a lease (120 s) são provisórios; AGENT com intervalo acima de lease − margem recusa jobs (documentado no relatório da entrega).
- A capacidade própria de atribuição ativo↔AGENT (B8) segue pendente; o filtro por site/etiqueta/estado depende do cadastro atual.
- A decisão sobre job `uncertain` existe só como rotina interna (`resolve_uncertain`); API/CLI para pessoas ainda não foi exposta (resolvido na seção "Trilha S3" abaixo).
- Fila grande por AGENT (milhares de ativos) e paginação de ofertas não foram medidas.
- Não executados nesta entrega: suítes de outbox/NATS, teste de atualização de sites e a suíte inteira do workspace.

### Trilha S3: pendências de API (filtro por ativo e decisão de job incerto)

Código: [`collections_api.rs`](../../../Tarantula-SERVER/src/collections_api.rs), [`collections_cli.rs`](../../../Tarantula-SERVER/src/collections_cli.rs), `jobs.rs` (duas resoluções novas), migração [`0202_jobs_by_asset.sql`](../../../Tarantula-SERVER/migrations/0202_jobs_by_asset.sql), OpenAPI (lint: 0 violações). Provas em `tests/collections_api.rs`. Esta seção resolve a dívida "a decisão sobre job `uncertain` só existe como rotina interna" da lista acima.

**Filtro `asset_id`.** `GET /organizations/{o}/collections?asset_id=` lista só os pedidos que têm job do ativo; cada item conta **só os jobs desse ativo** (um lote de 200 mostra o único job do ativo). Ativo sem coleta ou de outra organização é página vazia, nunca erro; valor que não é token de ativo é `400`. Índice `jobs_by_asset (organization_id, asset_id, collection_id)` (0202). Medido (PostgreSQL 18.6 descartável, 150 000 jobs, 30 000 pedidos, 75 jobs do ativo, `EXPLAIN ANALYZE`): varredura sequencial 13,5 ms e 3 406 buffers; com o índice 1,1 ms e 303 buffers. Não é capacidade: o custo passa a seguir os jobs do ativo, e a página ainda agrega todos os pedidos do ativo antes de cortar (um ativo coletado de hora em hora acumula milhares; keyset por `seq` dentro do índice fica como dívida).

**Decisão de job incerto** (`POST /organizations/{o}/collections/{c}/jobs/{j}/resolution`, `Idempotency-Key`, corpo estrito `{decision: retry|discard, note, confirm: true}`).

| Regra | Decisão |
|---|---|
| Autoridade | `PolicyManage` (administradores; a mesma que cancela a coleta de outro): operador e leitor `403` **mesmo com grant**; autorização antes do corpo. Sem capacidade nova. |
| `retry` | Opera o equipamento de novo: além da autoridade exige `CollectionRun` com grant que cubra o ativo **agora**, de todos os papéis (DEC-126 #4); aceita um **novo job** (novo pedido, `retry_of` no eco) pela mesma regra de `createCollection` para um ativo (`left_out`, teto, modelo, `hold_grant`), com validade = fim do grant vigente. O incerto fecha `cancelled` com `closed_reason = uncertain_resolved` e nunca roda de novo; relatório tardio do AGENT antigo é `Stale`. |
| `discard` | Fecha `cancelled` / `uncertain_discarded`; não executa nada, **não exige grant**. |
| Recusas | `409 previous_holder_may_still_act` (retry antes do fim da lease sob a qual rodou, `retry_not_before`), `409 cancellation_requested` (retry; descartar vale), `409 job_not_uncertain`, `422 retry_not_supported` (job que não é coleta de configuração: fatos de agenda; descartar vale), `404` (job de outra coleta/organização), `400 confirm = required_true`. Tudo atômico: recusa não fecha nem cria nada. |
| Auditoria | `job.resolved` (ator = quem decidiu), e no retry `collection.accepted` e `collection.retry_accepted` (`job_id` do antigo, `collection_id` do novo). Chave repetida com o mesmo corpo devolve a primeira resposta; com outro corpo, `409`. |
| CLI | `tarantula-server collections resolve --organization --collection --job --decision retry\|discard [--server 127.0.0.1:8080]`: **cliente HTTP da mesma API** (login, senha e TOTP por prompt mascarado; nota; digitar `SIM`), sem acesso ao banco e sem regra própria; só loopback; terminal interativo obrigatório. |

**Decisões propostas (o Gerente confirma).** (1) O `retry` da API é **novo job com nova autorização**, não a "nova tentativa" do mesmo job (`Resolution::Retry`, mantida e testada como rotina interna): o job antigo tem `authorized_until` imutável e normalmente vencido, e o M1 impede iniciar depois dele. (2) Autoridade `PolicyManage` + grant só no `retry`; `discard` sem grant (não opera equipamento). (3) Nomes `uncertain_resolved`/`uncertain_discarded` em `closed_reason` (o comentário da 0160 diz "o SERVER, não uma pessoa": agora também uma pessoa; `resolved_by` a identifica). (4) CLI como cliente HTTP, não acesso direto ao banco. (5) Job de fatos não é repetido por aqui.

**Provado** (`tests/collections_api.rs`): retry como novo job (validade do grant novo de 2 h, ator, auditoria ligando os três fatos, replay idempotente, chave com outro corpo, segunda decisão); discard (ativo livre depois); negação para **cada papel** (sem sessão `401`, outra organização `404`, leitor, operador com grant e sem grant `403`, administrador e global sem grant: `retry 403` e `discard 200`, administrador com grant e global com vínculo+grant: `retry 200`, organização suspensa `403`); retry recusado fecha e cria nada (grant de outro ativo, lease não terminada, cancelamento pedido, ativo sem endereço, job de fatos); corpo e ordem (`403` antes de `400`); cadeia real com AGENT (`Uncertain` → espera da lease → retry → relatório tardio `Stale` → o novo job é o ofertado); CLI contra o servidor real em loopback (não confirmado, senha errada, operador e leitor `403` como no HTTP, administrador com grant, nota na auditoria, nenhum segredo na saída, endereço recusado, terminal não interativo, `parse` em teste de unidade). **Mutações** (8 no total da trilha, 4 aqui): filtro por ativo removido, autoridade trocada por leitura, verificação de `retry_not_before` removida: **mortas**; decisão de grant por ativo no retry removida: **sobrevive, redundância deliberada** (o `hold_grant` decide de novo com o ativo travado e recusa sozinho; as duas camadas juntas não foram mutadas).

**Não provado / dívidas.** Linha de pedido da CLI com TTY real (só terminal simulado); buffers do cliente HTTP não são zerados (a senha e o token ficam em `Zeroizing` até o corpo da requisição); a WEB não tem tela dessa decisão nem texto para os dois `closed_reason` novos (`AssetCollectTab.vue::closedText`: trilha W3); `decision` e `retry_of` não estão em `DETAIL_KEYS` da leitura de auditoria (o evento grava, a leitura mostra `job_id` e `collection_id`); retry de job de fatos fora; a lista por ativo não tem keyset interno (acima). Coleta de hora em hora de um ativo e `uncertain` em massa não foram medidos. Verificação de 10/11/2026 (`tools/verificar.py`, PostgreSQL 18.6 descartável): `collections_api` 30 testes (11 novos), com `dispatch`, `jobs`, matriz, `contract`, `authorization`, `roles`, `audit_read`, `schedules*`: 159 passaram, 0 falharam, 0 ignorados; `lib` do SERVER 227 (inclui `parse` da CLI). Uma rodada única de `--afetados` com 55 suítes juntas deu 42 falhas (33 delas 503 em `schedules*`, 1 em `retention`, 1 alvo do `lib`) que não se repetiram ao rodar as mesmas suítes em lotes menores: tratadas como saturação do banco compartilhado com outras trilhas, não investigadas a fundo.

### Revisão do Sênior (migração 0171)

A 0170 é imutável; tudo abaixo está em `0171_retention_review.sql` (rotinas substituídas com `CREATE OR REPLACE`, uma tabela, três colunas, dois gatilhos, um índice) e em `src/retention.rs`.

| Item | Decisão e prova |
|---|---|
| A1 | `keep_versions` vale também para ativo excluído; só a versão atual é liberada quando todas as demais saem. Teste: quantidade sozinha remove as duas mais antigas e preserva a mais nova; idade E quantidade nunca esvazia; só idade esvazia e o ativo vira purgável. |
| M1 | Carência de 24 h para política mais severa (decisão 11); `updated_at` por gatilho `BEFORE` (`clock_timestamp()`); `retention_policy.updated` por gatilho `AFTER` (ator = `updated_by`). Testes: primeira política sem efeito até a carência; apertar 60 para 20 dias remove só o vencido nas duas; mudar de novo não encurta; o aplicativo não grava `updated_at`/`previous_*`/`revision` no `INSERT` nem no `UPDATE` (`42501`) e nem o proprietário consegue (o gatilho sobrescreve); a auditoria sai do banco (uma por mudança, sem duplicata do aplicativo). |
| M2 | `purge_deleted_assets` só toca organização ativa. Teste: suspensa mantém o ativo, ativa o apaga. |
| M3 | Quantidade pela ordem de chegada. Teste: uma versão que chega por último dizendo ter sido observada em 1970 fica dentro de `keep_versions = 1`. |
| M4 | (a) Invólucro de `ingest_config_collection`: `PTA23` + artefato liberado pela retenção (memória `config_artifact_purges`) vira coleta **falha** `artifact_purged` (não erro de retry); um artefato nunca enviado continua `ArtifactsPending`. (b) **não feito** (limites). Teste: relatório com artefato liberado e lápide já removida vira falha visível (status `collection_failed` do ativo, auditoria, repetição = replay); relatório sem upload continua retentável. |
| M5 | Pré-filtro por ativo (`retention_candidate_assets`) e cursor por `asset_id`; só as versões candidatas travadas (`FOR UPDATE SKIP LOCKED`). Teste de volume (limites). |
| B1 | Texto e teste: o proprietário com o ajuste consegue apagar; a barreira são os `GRANT`s; o runtime que nomeia o ajuste continua barrado (`42501`). |
| B2 | As referências das versões condenadas saem antes do `DELETE`, com um `moment` só por chamada; a limpeza das vencidas das que ficam é ao fim. Teste: referência vencida de uma versão vencida não bloqueia a execução. |
| B3 | `retention.run_requested` antes de rodar; trava consultiva de transação por organização (`409 retention_run_in_progress`, liberada pelo rollback se o pedido for cancelado). Teste: o pedido recusado é auditado e não remove nada. |
| B4 | `r_more` exato (testes: limite igual ao que está vencido não é "mais"). |
| B5 | `retention_clean_gone_asset(org, ativo, limite)` apaga coletas e libera artefatos por lote e diz se terminou. Teste: 25 coletas, limite 10 (10, 10, 5). |
| B6 | Teste determinístico: a rotina real de ingestão com a transação aberta; a execução não espera, não toca o ativo, diz `complete: false`; depois leva o ativo. |
| B7 | Dívidas acima (relatório em trânsito, papel de manutenção, encadeamento do `run_requested`). |

**Mutações da revisão** (uma rotina da 0171 redefinida com o defeito, os testes que a pegam rodados, a rotina restaurada; 18 mutações, todas mortas): quantidade ignorada para ativo excluído (A1); carência ignorada na primeira política (nas duas camadas, `retention_candidates` e `retention_candidate_assets`: cada camada sozinha sobrevive porque a outra a cobre), ignorada em relação à política anterior, e a poda de coletas dentro da carência (M1); `updated_at` deixado ao chamador, `previous_*` escolhido pelo chamador, gatilho de auditoria mudo (M1); organização suspensa purgada (M2); quantidade pelo instante observado (M3); invólucro que repete para sempre, e a retenção que esquece o que liberou (M4); pré-filtro estrito demais (M5); espera por versão travada e por ativo em ingestão (B6); referências das versões removidas mantidas (B2); `r_more` sempre verdadeiro (B4); limpeza sem limite (B5); trava de execução manual removida (B3, no Rust). Não há teste que prove o pré-filtro **barato** (só que não perde nem acrescenta ativos): o custo é medido, não afirmado.

