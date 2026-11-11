> Parte do [CONTRATO-OND-05](../CONTRATO-OND-05.md) (índice, matriz de permissões, regras transversais e perguntas abertas). Um arquivo por tarefa: trilhas paralelas editam arquivos diferentes. **Rascunho (05-T1, revisto em 05-T1b). Revisão do Sênior obrigatória (RLS, reconciliação, isolamento).**

## Topologia no SERVER, e coleta de vizinhos no AGENT (05-T5)

Fontes: [05-T0](05-T0-protocolo.md) (mensagens, `neighbors.collect` e *minor*), ARQUITETURA ("Topologia: combinar observações de interfaces e vizinhança (por exemplo LLDP/CDP por coleta autorizada), inventário e relações manuais, sem inventar enlaces pela proximidade dos IPs. Cada relação informa origem, coleta, horário, confiança e estado observado/inferido/manual/obsoleto. Mudança de nome/IP não apaga identidade física confirmada; conflito fica explícito para reconciliação. Consulta, descoberta, terminal e escrita têm permissões próprias"), roadmap 3.5 (T5: "proveniência obrigatória; nome/IP muda sem perder identidade; isolamento entre organizações"), P-52 (utilização só se coletada), DEC-016/017/075/113/120/126 #4/131, 03-T12 (ingestão no fechamento do job, `asset_facts`), 03-T13 (jobs, lease), 03-T14 (agendas e `facts.collect`), 03-T3 (capacidade `neighbors.collect`), 03-T19/T20 (vizinhos ainda sem formato fixo; quase nenhuma persona os exercita), CONTRATO-INVENTARIO, `Tarantula-AGENT/src/collector/snmp/mod.rs:181` (`lldp_neighbors`, **sem chamador hoje**), mockup ("Topologia viva", "11 nós · 12 enlaces · descoberta LLDP/CDP há 6 min", painel "Vizinhos LLDP"). Código novo **SERVER**: `Tarantula-SERVER/src/topology.rs`, `topology_api.rs`, migração `0430_topology.sql` (`0431` é a correção), `tests/topology.rs`, *codec* `crates/contracts/src/neighbors.rs`. Código novo **AGENT** (T5-A): `Tarantula-AGENT/src/neighbors.rs`, `tests/neighbors.rs`; **sem** migração do AGENT (o relatório segue no `JobFinish`; faixa `0035–0039` reservada e vazia). T5-S e T5-A podem ser trilhas diferentes (arquivos disjuntos); este arquivo é o contrato dos dois.

### O que é

O grafo do produto é o conjunto de **nós** (ativos gerenciados e vizinhos não gerenciados) e **enlaces** (cada um com origem, confiança, instante e estado). Os enlaces observados vêm do que **cada equipamento diz ver** (tabela de vizinhos), coletado pelo AGENT com o grant de coleta de quem pede (ou pela agenda); enlaces manuais vêm de pessoa autorizada. **Nada é inventado por proximidade de IP** e o vocabulário `inferred` existe **sem nenhuma regra na v1** (Pergunta 9a). A utilização de enlace (P-52) **não existe** na v1: nenhum contador é coletado e o campo é omitido da API e da tela.

### Registro canônico de vizinhos (`TARANTULA_AGENT_NEIGHBORS_V1`)

JSON dentro de `JobFinish.report`, **um por ativo e coleta**; campo desconhecido ⇒ relatório recusado.

| Campo | Regra |
|---|---|
| `asset_id` | o do job (o SERVER confere; relatório de outro ativo é recusado) |
| `source` | `snmp_lldp_mib` (v1) \| `session_lldp` \| `session_cdp` (estes dois só após a extensão do modelo, Pergunta 9b; antes disso o AGENT devolve `unsupported_source`) |
| `complete` | `true` só se a tabela foi lida **inteira** (um passeio cortado por limite/tempo ⇒ `false`: só acrescenta, nunca "substitui") |
| `neighbors[]` (≤ 512) | `local_port` (nome normalizado ≤ 64; para SNMP, `lldpLocPortId`/`ifName` mapeado do índice), `protocol` (`lldp`\|`cdp`), `remote_chassis_id` (normalizado: MAC em minúsculas com `:` quando o subtipo é endereço; senão texto ≤ 64) e `remote_chassis_subtype`, `remote_port_id` (≤ 64), `remote_port_desc` (≤ 128, opcional), `remote_sysname` (≤ 128, opcional), `remote_mgmt_address` (IPv4 literal, opcional), `capabilities[]` (vocabulário LLDP fechado, opcional) |

Teto: 512 vizinhos e 128 KiB; acima, o AGENT falha o job com `neighbors_over_limit` (**nunca** corta em silêncio, LIÇÕES 6). Texto: controle removido; tamanho acima do campo recusa. O relatório **só** descreve o que o equipamento diz; o conteúdo é dado (regra transversal 6).

### Nós (`topology_nodes`) e identidade

`kind`: `asset` (um por ativo da organização, **identidade = id do ativo**, estável a renomeação e troca de IP) \| `neighbor` (não gerenciado). Identidade do vizinho: **`chassis_id`** quando o equipamento o informa (único por organização); sem ele, `(organização, nome em minúsculas)`. **Tudo que um vizinho informa é *anúncio unilateral* de um terceiro: forjável por qualquer equipamento do segmento (M6).** Nome, `mgmt_address` e descrição são **atributos** atualizados no lugar (a identidade física não muda; vizinho **sem** chassis que troca de nome vira outro nó e o antigo envelhece: nenhuma inferência de que "é o mesmo"). **Vínculo vizinho → ativo** (`bound_asset_id`, os enlaces passam a ligar o nó do ativo) e confiança `high` (M6): **só com a confirmação do enlace reverso pela coleta do próprio ativo**, isto é, o ativo B candidato ao vínculo tem relatório `complete` **dele mesmo**, dentro de `stale_after`, que lista o ativo relator A numa porta (por chassis ou nome que já resolvem a A). Para o vínculo automático exigem-se **as duas coisas**: (a) evidência forte do anúncio (`chassis_id` igual ao fato `chassis_id` do ativo, ou `remote_mgmt_address` igual ao `management_ip` **e** `remote_sysname` igual ao hostname do ativo, dois atributos independentes) **e** (b) o enlace reverso confirmado pelo B. **Anúncio unilateral sem o reverso** (mesmo com chassis igual) ⇒ enlace `medium` e **sugestão** (`suggested_asset_id`, sem efeito no grafo); IP sozinho ou nome sozinho idem; vínculo/desvínculo manual por `topology_link.manage`. Reavaliado a cada ingestão que cita o nó. Nunca cruza organizações (FK composta, RLS). **Pendência L10:** o fato `chassis_id` **não existe em lugar algum do SERVER** (busca em `.rs`/`.sql` de `Tarantula-SERVER`, 11/11/2026: nenhuma ocorrência): a evidência por `chassis_id` (e a regra forte 2 da T2) fica **inerte** até a dependência **05-D1** (coleta de fatos com `chassis_id`); até lá só vale o par endereço+nome **com** o enlace reverso; os testes usam **fixture** que grava o fato e **declaram** a limitação.

**Nós vizinhos não vinculados: teto e purga (M6).** Para impedir que anúncios forjados criem nós sem fim: no máximo **8 nós `neighbor` não vinculados por (ativo relator, porta local)** e **256 por ativo relator** (escolhas do contrato); o excedente é **recusado visivelmente** (`neighbor_node_limit`: contado no resumo do job e em `topology.ingest_failed`, o resto do relatório é aceito; nunca corte silencioso). Nó `neighbor` não vinculado **sem nenhum enlace `active` ou `conflict`** há mais que a retenção das observações (90 d, provisório) é **purgado** com seus enlaces obsoletos, item a item (um item ruim não para o lote, LIÇÕES 8).

### Enlaces (`topology_links`), proveniência, confiança e estados

Enlace = par de pontas `(nó, porta)` em **ordem canônica** (o par A–B e B–A é o mesmo registro). Campos: `source` (`lldp`\|`cdp`\|`snmp_lldp_mib`\|`inferred`\|`manual`; **obrigatório**), `confidence` (`high` **só** com as duas pontas concordando **e** o enlace reverso confirmado pela coleta do próprio ativo, M6; `medium` uma ponta ou anúncio unilateral; `low` reservado a `inferred`; `asserted` manual), `observed_by_a/b` (último instante em que **aquela** ponta o relatou), `first_observed_at`, `last_observed_at`, `state`, `note` (manual), `revision`. **Proveniência obrigatória no banco:** um enlace que não é `manual` precisa de pelo menos uma observação (gatilho); `manual` exige `created_by`. **Estados:** `active` \| `conflict` \| `rejected` (decisão de pessoa) \| `removed` (manual apagado; histórico mantido) \| `replaced` (a porta passou a ver outro vizinho). **`stale` (obsoleto) é derivado na leitura:** enlace não manual `active` cuja `last_observed_at` é mais velha que `stale_after` (padrão **72 h**, escolha do contrato, configurável 1 h–30 d por organização); enlace manual nunca fica obsoleto.

**Reconciliação (determinística; a ordem de chegada dos relatórios não muda o resultado final):** para cada relatório do ativo A (somente do ativo **do job**): (1) resolver o nó remoto (chassis → nó/vínculo; senão nome; senão criar); (2) *upsert* do enlace por chave canônica: atualiza a ponta de A e `last_observed_at` (por `max`, **nunca recua**); enlace `rejected` continua `rejected` (a observação é registrada e não o reabre); `conflict` só sai por observação consistente ou por decisão de pessoa; (3) se o relatório é `complete` e lista **outro** vizinho na mesma porta de A, o enlace antigo daquela porta vira `replaced` (só se a observação de A for **mais nova** que a última de A naquele enlace); (4) **concordância:** se a outra ponta é um ativo gerenciado com observação **própria** (relatório `complete` do **próprio** ativo, não o anúncio de terceiros) dentro de `stale_after` que cita o mesmo par ⇒ `confidence = high` (M6); (5) **conflito:** se a outra ponta B tem relatório `complete` dentro da janela que coloca a **porta q em outro vizinho**, ou um enlace manual na mesma porta aponta para outro par, os dois ficam `conflict` (e voltam a `active` quando observação posterior os torna coerentes). Toda observação vira linha em `topology_observations` (append-only; instante central; entrada ≤ 2 KiB; retenção 90 d, provisória) e o `topology_revision` da organização sobe (monótono; vira o ETag do grafo).

### Coleta de vizinhos (T5-A no AGENT; job `neighbors.collect`)

Usa o **mesmo pipeline de coleta por ativo** (03-T13: lease, *fencing*, `authorized_until`, credenciais e endereço do inventário): `dispatch.rs` acrescenta o tipo `neighbors.collect` ao lado de `facts.collect` (tratamento análogo ao do relatório de fatos). O AGENT (`neighbors.rs`): exige a capacidade `neighbors.collect` no modelo publicado do ativo (`model_without_neighbors` senão); v1 lê a **LLDP-MIB por SNMP** com o cliente existente (`lldpRemTable` + tabela local de portas para os nomes, uma coluna a mais que `lldp_neighbors` hoje lê), com os limites de passeio já existentes; **somente leitura**; devolve o registro canônico. O ativo continua sendo alcançado **só** no endereço do inventário e com a credencial de coleta (nada novo a autorizar além do grant). Agenda: o tipo `neighbors` entra em `schedules.rs` (uma linha; dono da trilha de agendas, Integrador), governado por `schedule.manage` (03-T14).

### API (sob `/api/v1/organizations/{o}/`)

| Rota | Capacidade | Efeito |
|---|---|---|
| `GET topology/graph` | `topology.read` | `?site`, `?focus` (nó ou ativo) + `?depth` (1–3), `?include_stale`, `?limit` (≤ 500 nós), `?group=site`, `?expand=<site>`. Devolve `nodes[]`, `links[]`, `clusters[]`, `truncated`, `generated_at`, `latest_observation_at` (a mais recente observação de vizinhos da organização, para o "há N min" da tela); **ETag** = `topology_revision` (`If-None-Match` ⇒ `304`). Acima de 300 nós (ou `group=site`) devolve **nós de agrupamento por site** (contagens), e `expand` traz o site; **nunca** corta enlaces em silêncio (`truncated: true` diz o que faltou). Sem *hash* de conteúdo e sem utilização |
| `GET topology/links`, `GET topology/links/{id}` | `topology.read` | cursor; filtros `state`, `source`, `confidence`, `asset`, `include_stale`; detalhe com até 20 observações |
| `POST topology/links` | `topology_link.manage` | enlace **manual** `{a:{node_id\|asset_id, port?}, b:{…}, note?}`; `Idempotency-Key`; pontas na própria organização; chave canônica única |
| `PATCH topology/links/{id}`, `DELETE topology/links/{id}` | `topology_link.manage` | `note` / apagar **só manual** (`removed`); `If-Match` |
| `POST topology/links/{id}/resolve` | `topology_link.manage` | `{decision: accept\|reject, note}` para `conflict` ou observado; `If-Match` |
| `GET topology/nodes`, `POST topology/nodes/{id}/bind`, `…/unbind` | `topology.read` / `topology_link.manage` | nós (`kind`, `unbound`, `suggested_asset_id`); vínculo manual |
| `POST topology/refresh` | `collection.run` (grant, **por ativo**); **conta de serviço: `x-service-access: role`, permitido só se o grant atual do dono permitir** (M9) | `{asset_ids[] ≤ 50 \| site_id}`, `Idempotency-Key`; um job `neighbors.collect` por ativo coberto; resposta `202 {accepted: [{asset_id, job_id}], refused: [{asset_id, reason}]}` com `reason` ∈ `not_authorized`, `not_served`, `model_without_neighbors`, `already_running`; nada some em silêncio; se `accepted` ficar vazio ⇒ `409` com a lista |
| `GET assets/{a}/neighbors` | `topology.read` | enlaces do ativo (vizinho, portas, `protocol`, `source`, `confidence`, estado derivado, `last_observed_at`) e `last_refresh_at`, para o painel Vizinhos |
| `GET|PUT topology-settings` | `topology_link.manage` | `stale_after_seconds`; `If-Match` |

`401` → `404` → `403` → `400`; outra organização ⇒ `404`. Quando o AGENT que serve o ativo não negociou o *minor* de `neighbors.collect` (T0, H2): `refresh` devolve esse ativo em `refused` com `reason = agent_outdated` e **nenhum** job é criado.

**Contas de serviço (DEC-131 #3; M9):** `GET topology/*`, `GET assets/{a}/neighbors` declaram `x-service-access: role` (**`topology.read` é elegível a token de leitura**, inclusive `reader`); `POST topology/refresh` declara `role` e o SERVER confere o **grant do dono** (`collection.run` por ativo): token de conta sem o grant do dono no ativo ⇒ ativo em `refused: not_authorized`; as operações de gestão de enlace/vínculo/ajuste são de administrador (a conta nunca o é): `403` por papel. Prova com controle positivo (a mesma rota com sessão humana autorizada).

### Matriz (T-04)

| Capacidade | Admin. global | Admin. org. | Operador | Leitor |
|---|---|---|---|---|
| `topology.read` | A | A | A | A |
| `topology_link.manage` | A* | A | — | — |
| `collection.run` (**Redescobrir**) | G | G | G | — |

### Auditoria (DEC-105: ids e contagens; **nunca** nomes/portas de vizinho)

`topology.link_created\|updated\|removed\|resolved`, `topology.node_bound\|unbound` (`node_id`, `asset_id`, `by: evidence\|manual`), `topology.conflict_opened\|resolved` (`link_id`; automático ou por pessoa), `topology.refresh_requested` (`accepted_count`, `refused_count`), `topology.ingest_failed` (`asset_id`, `refusal_code`). Chaves novas em `DETAIL_KEYS`: `link_id`, `node_id`, `decision`, `source`, `accepted_count`, `refused_count`. Evento de outbox opcional `topology.changed` (revisão da organização).

### Invariantes de segurança

- **S5-1** Proveniência obrigatória: `source` não nulo; enlace não manual sem observação é recusado pelo banco; manual exige autor.
- **S5-2** Isolamento: nós, enlaces, observações e vínculos por organização (FK composta, RLS `FORCE`); o mesmo *chassis*/MAC em duas organizações dá nós distintos.
- **S5-3** O relatório vale só para o ativo do job e para o AGENT da ficha; relatório de outro ativo/AGENT/ficha antiga recusado, o certo aceito.
- **S5-4** Nome/IP mudam no lugar; a identidade (ativo; chassis do vizinho) permanece; sem chassis, renome = outro nó (sem inferir).
- **S5-5** Vínculo vizinho→ativo só com evidência forte; o resto é sugestão; manual é auditado.
- **S5-6** Enlace manual nunca é sobrescrito por observação; divergência vira `conflict` explícito.
- **S5-7** `last_observed_at` nunca recua; `rejected` não é reaberto por observação; `replaced` só por observação mais nova.
- **S5-8** Obsolescência derivada pelo instante central (não por relógio do AGENT); manual não envelhece.
- **S5-9** Grafo limitado: nós ≤ 500 por resposta; agrupamento por site acima de 300; `truncated` explícito; relatório acima de 512 vizinhos/128 KiB falha visível.
- **S5-10** `refresh` confere o grant **por ativo**; ativo não coberto/sem AGENT/sem capacidade vai em `refused` com o motivo.
- **S5-11** Conteúdo de vizinho é dado: tamanho limitado, controle removido, mostrado como texto, nunca seleciona comando, modelo ou destino.
- **S5-12** Estados em duas camadas e trilhas imutáveis (observações, eventos): sem `UPDATE`/`DELETE` para o runtime.
- **S5-13** Utilização de enlace ausente (P-52): nenhum campo, coluna ou rota a expõe.
- **S5-14 (L4)** Para o papel **Leitor**, o nó `neighbor` não gerenciado é devolvido **sem `mgmt_address` e sem `chassis_id`** (informação de reconhecimento de rede análoga à do candidato de descoberta, que o Leitor não vê; provisório, Pergunta 8). Os demais papéis recebem o nó completo.
- **S5-15 (M6)** Vínculo automático e `high` só com o enlace reverso confirmado pela coleta do próprio ativo; anúncio unilateral é `medium` e sugestão; teto de nós vizinhos não vinculados por ativo/porta com recusa visível; purga dos obsoletos.
- **S5-16 (H2)** `neighbors.collect` só é despachado a AGENT com o *minor* negociado; senão `refused: agent_outdated`.

### Provas exigidas

`tests/topology.rs` (banco, `TARANTULA_TEST_REQUIRE_DB=1`, papel runtime e dono) e `neighbors.rs` (AGENT contra persona SNMP com LLDP do laboratório).

1. **Proveniência:** inserção direta de enlace sem fonte/observação ⇒ banco recusa; manual sem autor ⇒ recusa; controle positivo.
2. **Identidade:** renomear o ativo e trocar o `management_ip` mantém nó e enlaces; vizinho com chassis que muda de nome é o mesmo nó; vizinho **sem** chassis que muda de nome vira outro e o antigo envelhece; ativo recebe fato `chassis_id` depois (**fixture**; L10: declarar que em produção a regra está inerte até 05-D1): vínculo na próxima ingestão **se** o ativo confirma o enlace reverso. **M6:** anúncio de A com chassis ou endereço+nome de B **sem** relatório próprio de B que cite A ⇒ enlace `medium` e só sugestão, **nada** vinculado; com o relatório de B citando A ⇒ vinculado e `high` (controle positivo); um terceiro equipamento forjando o chassis de B ⇒ não vincula.
3. **Reconciliação:** permutações da ordem de chegada de dois relatórios (A–B) dão o mesmo grafo; concordância bilateral ⇒ `high`; uma ponta ⇒ `medium`; porta com outro vizinho ⇒ `replaced` só se mais nova; conflito entre A e B ⇒ `conflict` nos dois e volta a `active` com observação coerente; manual × observado divergentes ⇒ `conflict`, manual intacto; `rejected` não reabre.
4. **Isolamento:** o mesmo chassis em duas organizações; relatório do ativo da organização A citado no job da B ⇒ recusado; IDOR em todas as rotas; RLS como runtime e como dono.
5. **Limites:** 512/513 vizinhos e 128 KiB/acima (falha visível, nada cortado); **8º/9º nó vizinho não vinculado na mesma porta e 256º/257º por ativo (recusa visível `neighbor_node_limit`, resto aceito; M6)**; purga de nó sem enlace vivo após a retenção (item ruim não para o lote); grafo com 500/501 nós e agrupamento acima de 300; `truncated`; paginação.
6. **Tempo:** obsolescência com relógio injetado; observação com `collected_at` adiantado do AGENT não rejuvenesce além do instante central; `last_observed_at` não recua.
7. **`refresh`:** AGENT sem o *minor* ⇒ `refused: agent_outdated`, 0 jobs (com o *minor*, aceito: controle); **token de serviço** `operator` com grant do dono no ativo ⇒ aceito, sem o grant do dono ⇒ `refused: not_authorized`; operador com grant parcial ⇒ `accepted` e `refused` coerentes; Administrador global e da organização **sem** grant ⇒ recusados; ativo sem capacidade ⇒ `model_without_neighbors`; segundo pedido ⇒ `already_running`; nenhum ativo aceito ⇒ `409`.
8. **Leitor (L4):** o nó `neighbor` não gerenciado vem sem `mgmt_address` e sem `chassis_id` para o Leitor e completo para Administrador/Operador (controle positivo).
8b. **Entrada hostil:** nomes com `<script>`, controle, 10 KiB, MAC malformado, subtipo desconhecido, campo extra ⇒ recusa/remoção com vocabulário fechado.
9. **AGENT:** tabela LLDP da persona ⇒ registro canônico; passeio cortado ⇒ `complete=false`; tabela com 513 ⇒ `neighbors_over_limit`; modelo sem a capacidade ⇒ recusa; **somente leitura** (nenhum `set`).
10. **Mutações (8):** filtro de organização no nó; **vínculo automático sem o enlace reverso (M6)**; manual sobrescrito; detecção de conflito; derivação de obsolescência; conferência do grant por ativo no `refresh`; ativo do relatório = ativo do job; gatilho de proveniência. (A ordem canônica do par fica coberta pelo teste de permutação da prova 3, que falha se a chave não for canônica.)

### Dependências e riscos

Depende de **T0** (protocolo e *minor*), 03-T12/T13/T14 (pipeline e agendas), 03-T3 (capacidade), T2 (nada técnico; ordem) e, para a evidência por `chassis_id`, da dependência **05-D1** (L10). Nenhuma dependência nova. **Riscos:** (a) vizinhos em sessão-texto exigem a extensão aditiva do modelo (Pergunta 9b); até lá só SNMP LLDP-MIB, e `neighbors` quase não tem persona de laboratório (03-T19), então a fidelidade da topologia no laboratório depende do que os simuladores publicam (roadmap 3.5); (b) LLDP/CDP costumam estar desligados ou limitados por fabricante: o grafo mostra o que há, com idade; (c) 1.000+ nós é hipótese a medir (T6/T11); (d) `inferred` sem regra pode frustrar a expectativa de "enlaces completos" (Pergunta 9a).

### Migrações

SERVER `0430` (implementação), `0431` (correção da revisão); `0432–0439` livres. AGENT `0035–0039` **reservadas e vazias**.

> **Numeração efetiva (Gerente, trilha TOP):** a implementação usou a faixa **0420–0429** do SERVER (`0420_topology.sql`; `0421` reservada à correção da revisão do Sênior) e, no AGENT, **`0035_agent_jobs_neighbors.sql`** (a faixa 0035–0039 não estava vazia de necessidade: ver "Decisões", item 8).

## Implementação, provado / não provado / dívidas (05-T5, 11/11/2026, Pleno, trilha TOP, slot `p2b`)

### O que entrou, por arquivo

**SERVER.** `migrations/0420_topology.sql` (nós, enlaces, observações, configuração; RLS `FORCE`; gatilhos de proveniência, de estados e de imutabilidade; 7 rotinas `SECURITY DEFINER` com `search_path` fixo, `PTA20` e `REVOKE … FROM PUBLIC`; política de auditoria de sistema). `crates/contracts/src/neighbors.rs` (o codec e o parser estrito de `TARANTULA_AGENT_NEIGHBORS_V1`, o mesmo tipo que o AGENT escreve). `src/topology.rs` (ingestão e reconciliação, vínculo, estados derivados, purga, leitura do grafo), `src/topology_api.rs` (14 operações). Edições compartilhadas aditivas: `authorization.rs` (`TopologyRead`, `TopologyLinkManage` dentro de `catalog!` e `role_rule`), `roles.rs`, `audit_read.rs` (chaves `accepted_count`, `link_id`, `node_id`, `refusal_code`, `refused_count`), `service_routes.rs` (14 linhas), `lib.rs`, `http.rs`, `dispatch.rs` (ver abaixo), OpenAPI (14 operações com `x-service-access`, lint em 0 violações), `tests/authorization_matrix.rs` (3 endpoints), `tests/fixtures/migrations.sha256`, `tests/topology.rs` (33 testes).

**AGENT.** `src/neighbors.rs` (leitura da LLDP-MIB por GETBULK, nome da porta local, normalização, tetos), `src/jobs.rs` (`neighbors.collect` em `IMPLEMENTED_PROTOCOL_1_5_KINDS`; `Access::Snmp`; `collect_neighbors`; recusas `model_without_neighbors` e `unsupported_source`), `src/schedule.rs` (`Kind::Neighbors`; `Kind::parse` **não** o conhece), `src/jobs/change.rs` (uma alternativa de `match`), `migrations/0035_agent_jobs_neighbors.sql`, `tests/neighbors.rs` (7), `src/jobs/kind_tests.rs` (+1, 2 ajustados). `PROTOCOL_MINOR_WITH_JOBS` **não** subiu: o AGENT continua anunciando 1.4.

### Decisões do Pleno dentro do contrato (o Gerente confirma ou reverte)

1. **`refresh` nomeia o modelo** (`model_sha256`, `flow` opcional, mais `asset_ids` ou `site_id`): não existe vínculo ativo → modelo (a coleta de configuração também o pede). Sem fluxo `neighbors.collect` sobre SNMP no modelo, todo ativo vai em `refused: model_without_neighbors`.
2. **O minor negociado de cada AGENT é gravado** (`agent_protocol_minor`, só por rotina), porque o contrato exige `refused: agent_outdated` na API e o minor só existia em memória na sessão. Um AGENT que nunca pediu trabalho conta como não negociado (falha fechada).
3. **`dispatch_candidates` foi reposta (0251 + 1 predicado)** para não devolver `neighbors.collect`: sem isso a fila de um AGENT antigo esconderia o que vem atrás (dívida 2 da 05-T0). Qualquer trilha que redefina `dispatch_candidates` depois **precisa carregar o predicado** `job.kind <> 'neighbors.collect'`. `tests/topology.rs::the_queue_of_neighbors_jobs_of_an_outdated_agent_…` o prova (17 jobs de vizinhos mais velhos que um de configuração).
4. **Estados derivados.** `active`/`conflict`/`replaced` são recalculados do conjunto de observações (a ordem de chegada não muda o grafo, provado por permutação); `rejected`/`removed` são de pessoa e o gatilho recusa a transição sem sessão de usuário. `resolve: accept` reabre um rejeitado ou confirma um conflito **até a próxima observação**; para encerrar um conflito, rejeita-se o outro enlace.
5. **`remote_chassis_id` e `remote_chassis_subtype` são opcionais** no codec (os dois ou nenhum; sem eles exige-se `remote_sysname`): é o que dá sentido à identidade "sem chassi" do contrato.
6. **A ingestão lê o inventário por três rotinas `SECURITY DEFINER`** (`topology_evidence`, `topology_nodes_like_asset`, `topology_reverse_confirmed`): a sessão do AGENT não tem usuário e a política de `assets`/`asset_facts` não a deixa ler.
7. **AGENT só SNMPv2c** (a credencial `snmp_v3` não traz os protocolos de autenticação e de privacidade; fica `credential_kind_mismatch`). O opt-in da versão legada é o modelo listar `v2c` **e** a credencial ser `snmp_v2c`.
8. **Migração do AGENT**: `agent_jobs.kind` tem um `CHECK` (0014) que não aceita `neighbors.collect` e o SQLite não o altera: a tabela é recriada com as linhas copiadas (0035). Contradiz o "sem migração do AGENT" do rascunho.
9. **Um vizinho cujo campo não cabe no registro fica de fora no AGENT** (contado em `skipped`, relatório `complete = false`) em vez de fazer o SERVER recusar o relatório inteiro: um equipamento hostil não derruba a coleta dos outros nem a esconde.
10. `unbind` só limpa o vínculo (os enlaces já religados ficam no ativo); um vínculo por evidência pode se refazer na próxima observação.

### Provado (executado em 11/11/2026, `CARGO_TARGET_DIR=C:/tarantula-target-p2b`)

`python -X utf8 tools/verificar.py run --suites topology`: **33 passaram, 0 falharam, 0 ignorados** contra PostgreSQL descartável (`TARANTULA_TEST_REQUIRE_DB=1`, papel runtime sem LOGIN e dono sem BYPASSRLS). `cargo test -p tarantula-contracts --lib neighbors`: 8. AGENT: `--test neighbors` 7, `--lib kind_tests` 5. `openapi_lint.py`: 0 violações (238 operações). `cargo clippy --workspace --all-targets --offline -- -D warnings` limpo. `verificar run --afetados`: **FALHOU com 2 de 2262** (passou 2262, falhou 2, ignorado 3, 9 puladas, 4 impedidas; fmt e clippy ok): `retention::a_deleted_asset_with_many_records_is_cleaned_in_bounded_steps` (passou ao ser rodada de novo, junto de `service_accounts`, `authorization_matrix`, `migrations_checksums`, `dispatch` e `service_access_contract`: 109 passaram, 0 falharam; **não investigado como flake**, só observado sob carga) e `service_accounts::closed_routes_…` (o teste lista as operações abertas a token: acrescentei `refreshTopology`, corrigido). Puladas/impedidas são as de laboratório e volume pequeno de sempre (Telnet, personas, `snmpd` pela rede do Podman).

Por requisito: proveniência (banco recusa enlace sem fonte, sem observação, manual sem autor; controle positivo), identidade (renomear e trocar o IP mantém nó e enlaces; chassi muda de nome = mesmo nó; sem chassi = outro nó), M6 (anúncio unilateral = `medium` e sugestão; reverso confirmado pelo ativo = vínculo e `high`; terceiro que forja o chassi não vincula, com o fato `chassis_id` **gravado por fixture: em produção a regra por chassi está inerte até 05-D1, L10**), permutação de ordem, `replaced` só com relatório completo e mais novo (nas duas ordens de chegada), conflito e retorno a `active`, manual intacto, `rejected` não reaberto, `last_observed_at` não recua (nem por SQL como dono), isolamento (mesmo chassi em duas organizações, IDOR em todas as rotas de enlace, RLS como runtime e como dono nas 4 tabelas, escrita cruzada recusada, `UPDATE`/`DELETE`/`TRUNCATE` do histórico recusados), relatório de outro ativo/tentativa/organização recusado e auditado sem conteúdo de vizinho, tetos (8º/9º por porta, 256/257 por ativo, 512/513 e 128 KiB com recusa visível e nada gravado, purga item a item), grafo 300/301 (agrupa) e 500/501 (`truncated`, `omitted_*`), paginação por cursor, ETag e `304`, obsolescência pelo relógio injetado (+73 h; manual nunca envelhece; observação futura do AGENT não rejuvenesce), Leitor sem endereço nem chassi (grafo, nós e observações) contra Operador/Administrador (controle), `refresh` (minor 4 ⇒ `agent_outdated` e 0 jobs, minor 5 ⇒ aceito, `already_running`, `not_served`, `model_without_neighbors`, grant por ativo para todos os papéis, parcial, token de serviço com o grant do dono e sem ele), ordem `401 → 404 → 403 → 400`, rotinas com `PTA20`/`PTA01` e sem `EXECUTE` para PUBLIC, entrada hostil (controle removido e contado, `<script>` como texto, 10 KiB, MAC malformado, subtipo e capacidade desconhecidos, campo extra).

### Mutações (8; quebrar uma proteção, rodar `--suites topology`, restaurar, conferir SHA-256 antes e depois: **todos restaurados**)

| # | Proteção quebrada | Teste que falhou |
|---|---|---|
| 1 | política RLS dos enlaces aceita qualquer organização | `row_level_security_hides_the_rows_…` |
| 2 | vínculo sem o enlace reverso confirmado pelo ativo | `a_unilateral_announcement_is_a_suggestion_…`, `the_chassis_fact_is_evidence_too_…` |
| 3 | Operador gerencia enlaces | `a_reader_sees_an_unmanaged_neighbor_…` (a linha do Operador) |
| 4 | teto de nós vizinhos não vinculados | `the_ninth_unbound_neighbor_…`, `the_two_hundred_fifty_seventh_…` |
| 5 | detecção de conflito | `a_manual_link_is_never_overwritten_…`, `a_claim_about_a_port_…` |
| 6 | grant por ativo no `refresh` (usa o portão da organização) | `refresh_needs_a_grant_that_covers_each_asset_…`, `a_service_token_refreshes_only_…` |
| 7 | ativo do relatório ≠ ativo do job | `a_report_is_only_the_report_of_its_own_job_asset_and_attempt` |
| 8 | gatilho adiado de proveniência | `the_database_refuses_a_link_without_provenance_…` |

Mortas: 8. Sobreviventes: nenhum. **Não mutados** (cobertos por teste, sem mutação por causa do teto de 8): derivação de obsolescência, "manual sobrescrito por observação" (a regra está em `settle_confidence` e no gatilho de proveniência imutável), imutabilidade do histórico. **Redundância deliberada:** os filtros `organization_id` explícitos nas consultas repetem a RLS; a mutação 1 quebra a camada do banco, a das consultas não foi mutada isoladamente. As mutações 2 e 3 também derrubaram o `clippy` do passo (código morto), não só o teste.

### Não provado, impedido e dívidas

1. **Job `neighbors.collect` de ponta a ponta** (despacho do SERVER → `prepare` no AGENT → credencial `snmp_v2c` do cofre → `JobFinish` → reconciliação): **não executado**. O AGENT anuncia 1.4 e o SERVER só entrega o tipo a quem negociou 1.5; a fiação de `jobs.rs` (`prepare`, `Access::Snmp`, `collect_neighbors`) está **compilada e coberta só pela leitura da tabela** (`tests/neighbors.rs`, contra o agente SNMP simulado) e pela ingestão do SERVER com o relatório do mesmo codec (`tests/topology.rs`). Fechar quando a OND-05 subir o anúncio.
2. **`topology.read` ficou elegível a token de serviço** (decisão do Gerente, depois da entrega): `Capability::service_eligible`, migração `0502_service_scopes_topology.sql` (recria `service_scopes_valid` com o nome a mais em `reader` e `operator`), teste de vocabulário lendo a 0502 e `tests/topology.rs::a_token_of_topology_read_…` (o papel da CONTA decide o que o vizinho mostra; sem o escopo `403`; gerir segue humano: `topology_link.manage` e as rotas de gestão dão `403`). `POST topology/refresh` com token já estava provado.
3. **Agenda `neighbors` em `schedules.rs`** não entrou (o `CHECK` de 0300 só conhece `config`, `facts`, `policy_evaluation`; exige migração e é da trilha de agendas).
4. **Vizinhos de sessão-texto** (`session_lldp`, `session_cdp`): `unsupported_source` no AGENT (Pergunta 9b). **`remote_mgmt_address`** não é lido pelo AGENT (`lldpRemManAddrTable` tem índice composto): a evidência por endereço+nome só existe para vizinhos que a coleta de sessão trouxer; hoje só o endereço informado por simulador/fixture. SNMPv3 sem protocolos na credencial.
5. **Portas comparadas como texto exato** (o enlace só se funde e vira `high` quando os dois lados escrevem a mesma porta); a normalização por fabricante é medição de T11.
6. **Desempenho não medido** (DEC-015): a reconciliação faz consultas por entrada (até 512) sob uma trava consultiva por organização; a avaliação de vínculo varre `assets` por nó candidato; o grafo carrega até 20.000 enlaces vivos e agrupa em memória. Nada disto é capacidade.
7. **Retenção das observações de 90 dias** de nós vivos não foi implementada (só a purga do nó vizinho sem enlace vivo, no relatório seguinte da mesma organização, sem laço próprio no `main.rs`: não editei `main.rs`). A conferência de "janela de validade da observação reversa" usa observações dentro de `stale_after`, não "o último relatório" do ativo.
8. **Um terceiro pode abrir `conflict`** sobre um enlace verdadeiro ao reivindicar a porta de um ativo (a regra do contrato marca os dois lados): fica explícito, mas é superfície de ruído (M6 limita vínculo e `high`, não conflito).
9. **`dispatch_candidates` substituída** (decisão 3): conferir na integração com a trilha DSV (0400) que ela não a redefina sem o predicado.
10. WEB (T6/T10) e agenda de laboratório (persona com LLDP) fora desta tarefa. A numeração 0430/0431 do rascunho ficou obsoleta (0420/0421).
