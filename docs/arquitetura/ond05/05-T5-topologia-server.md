> Parte do [CONTRATO-OND-05](../CONTRATO-OND-05.md) (índice, matriz de permissões, regras transversais e perguntas abertas). Um arquivo por tarefa: trilhas paralelas editam arquivos diferentes. **Rascunho (05-T1). Revisão do Sênior obrigatória (RLS, reconciliação, isolamento).**

## Topologia no SERVER, e coleta de vizinhos no AGENT (05-T5)

Fontes: ARQUITETURA ("Topologia: combinar observações de interfaces e vizinhança (por exemplo LLDP/CDP por coleta autorizada), inventário e relações manuais, sem inventar enlaces pela proximidade dos IPs. Cada relação informa origem, coleta, horário, confiança e estado observado/inferido/manual/obsoleto. Mudança de nome/IP não apaga identidade física confirmada; conflito fica explícito para reconciliação. Consulta, descoberta, terminal e escrita têm permissões próprias"), roadmap 3.5 (T5: "proveniência obrigatória; nome/IP muda sem perder identidade; isolamento entre organizações"), P-52 (utilização só se coletada), DEC-016/017/075/113/120/126 #4, 03-T12 (ingestão no fechamento do job, `asset_facts`), 03-T13 (jobs, lease), 03-T14 (agendas e `facts.collect`), 03-T3 (capacidade `neighbors.collect`), 03-T19/T20 (vizinhos ainda sem formato fixo; quase nenhuma persona os exercita), CONTRATO-INVENTARIO, `Tarantula-AGENT/src/collector/snmp/mod.rs:181` (`lldp_neighbors`, **sem chamador hoje**), mockup ("Topologia viva", "11 nós · 12 enlaces · descoberta LLDP/CDP há 6 min", painel "Vizinhos LLDP"). Código novo **SERVER**: `Tarantula-SERVER/src/topology.rs`, `topology_api.rs`, migração `0430_topology.sql` (`0431` é a correção), `tests/topology.rs`, *codec* `crates/contracts/src/neighbors.rs`. Código novo **AGENT** (T5-A): `Tarantula-AGENT/src/neighbors.rs`, `tests/neighbors.rs`; **sem** migração do AGENT (o relatório segue no `JobFinish`; faixa `0035–0039` reservada e vazia). T5-S e T5-A podem ser trilhas diferentes (arquivos disjuntos); este arquivo é o contrato dos dois.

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

`kind`: `asset` (um por ativo da organização, **identidade = id do ativo**, estável a renomeação e troca de IP) \| `neighbor` (não gerenciado). Identidade do vizinho: **`chassis_id`** quando o equipamento o informa (único por organização); sem ele, `(organização, nome em minúsculas)`. Nome, `mgmt_address` e descrição são **atributos** atualizados no lugar (a identidade física não muda; vizinho **sem** chassis que troca de nome vira outro nó e o antigo envelhece: nenhuma inferência de que "é o mesmo"). **Vínculo vizinho → ativo** (`bound_asset_id`, os enlaces passam a ligar o nó do ativo): automático **só** com evidência forte (`chassis_id` igual ao fato `chassis_id` do ativo, ou `remote_mgmt_address` igual ao `management_ip` **e** `remote_sysname` igual ao hostname do ativo, dois atributos independentes); IP sozinho ou nome sozinho gera só **sugestão** (`suggested_asset_id`, sem efeito no grafo); vínculo/desvínculo manual por `topology_link.manage`. Reavaliado a cada ingestão que cita o nó. Nunca cruza organizações (FK composta, RLS).

### Enlaces (`topology_links`), proveniência, confiança e estados

Enlace = par de pontas `(nó, porta)` em **ordem canônica** (o par A–B e B–A é o mesmo registro). Campos: `source` (`lldp`\|`cdp`\|`snmp_lldp_mib`\|`inferred`\|`manual`; **obrigatório**), `confidence` (`high` as duas pontas concordam; `medium` uma ponta; `low` reservado a `inferred`; `asserted` manual), `observed_by_a/b` (último instante em que **aquela** ponta o relatou), `first_observed_at`, `last_observed_at`, `state`, `note` (manual), `revision`. **Proveniência obrigatória no banco:** um enlace que não é `manual` precisa de pelo menos uma observação (gatilho); `manual` exige `created_by`. **Estados:** `active` \| `conflict` \| `rejected` (decisão de pessoa) \| `removed` (manual apagado; histórico mantido) \| `replaced` (a porta passou a ver outro vizinho). **`stale` (obsoleto) é derivado na leitura:** enlace não manual `active` cuja `last_observed_at` é mais velha que `stale_after` (padrão **72 h**, escolha do contrato, configurável 1 h–30 d por organização); enlace manual nunca fica obsoleto.

**Reconciliação (determinística; a ordem de chegada dos relatórios não muda o resultado final):** para cada relatório do ativo A (somente do ativo **do job**): (1) resolver o nó remoto (chassis → nó/vínculo; senão nome; senão criar); (2) *upsert* do enlace por chave canônica: atualiza a ponta de A e `last_observed_at` (por `max`, **nunca recua**); enlace `rejected` continua `rejected` (a observação é registrada e não o reabre); `conflict` só sai por observação consistente ou por decisão de pessoa; (3) se o relatório é `complete` e lista **outro** vizinho na mesma porta de A, o enlace antigo daquela porta vira `replaced` (só se a observação de A for **mais nova** que a última de A naquele enlace); (4) **concordância:** se a outra ponta é um ativo gerenciado com observação própria dentro de `stale_after` que cita o mesmo par ⇒ `confidence = high`; (5) **conflito:** se a outra ponta B tem relatório `complete` dentro da janela que coloca a **porta q em outro vizinho**, ou um enlace manual na mesma porta aponta para outro par, os dois ficam `conflict` (e voltam a `active` quando observação posterior os torna coerentes). Toda observação vira linha em `topology_observations` (append-only; instante central; entrada ≤ 2 KiB; retenção 90 d, provisória) e o `topology_revision` da organização sobe (monótono; vira o ETag do grafo).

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
| `POST topology/refresh` | `collection.run` (grant, **por ativo**) | `{asset_ids[] ≤ 50 \| site_id}`, `Idempotency-Key`; um job `neighbors.collect` por ativo coberto; resposta `202 {accepted: [{asset_id, job_id}], refused: [{asset_id, reason}]}` com `reason` ∈ `not_authorized`, `not_served`, `model_without_neighbors`, `already_running`; nada some em silêncio; se `accepted` ficar vazio ⇒ `409` com a lista |
| `GET assets/{a}/neighbors` | `topology.read` | enlaces do ativo (vizinho, portas, `protocol`, `source`, `confidence`, estado derivado, `last_observed_at`) e `last_refresh_at`, para o painel Vizinhos |
| `GET|PUT topology-settings` | `topology_link.manage` | `stale_after_seconds`; `If-Match` |

`401` → `404` → `403` → `400`; outra organização ⇒ `404`.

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

### Provas exigidas

`tests/topology.rs` (banco, `TARANTULA_TEST_REQUIRE_DB=1`, papel runtime e dono) e `neighbors.rs` (AGENT contra persona SNMP com LLDP do laboratório).

1. **Proveniência:** inserção direta de enlace sem fonte/observação ⇒ banco recusa; manual sem autor ⇒ recusa; controle positivo.
2. **Identidade:** renomear o ativo e trocar o `management_ip` mantém nó e enlaces; vizinho com chassis que muda de nome é o mesmo nó; vizinho **sem** chassis que muda de nome vira outro e o antigo envelhece; ativo recebe fato `chassis_id` depois: vínculo na próxima ingestão.
3. **Reconciliação:** permutações da ordem de chegada de dois relatórios (A–B) dão o mesmo grafo; concordância bilateral ⇒ `high`; uma ponta ⇒ `medium`; porta com outro vizinho ⇒ `replaced` só se mais nova; conflito entre A e B ⇒ `conflict` nos dois e volta a `active` com observação coerente; manual × observado divergentes ⇒ `conflict`, manual intacto; `rejected` não reabre.
4. **Isolamento:** o mesmo chassis em duas organizações; relatório do ativo da organização A citado no job da B ⇒ recusado; IDOR em todas as rotas; RLS como runtime e como dono.
5. **Limites:** 512/513 vizinhos e 128 KiB/acima (falha visível, nada cortado); grafo com 500/501 nós e agrupamento acima de 300; `truncated`; paginação.
6. **Tempo:** obsolescência com relógio injetado; observação com `collected_at` adiantado do AGENT não rejuvenesce além do instante central; `last_observed_at` não recua.
7. **`refresh`:** operador com grant parcial ⇒ `accepted` e `refused` coerentes; Administrador global e da organização **sem** grant ⇒ recusados; ativo sem capacidade ⇒ `model_without_neighbors`; segundo pedido ⇒ `already_running`; nenhum ativo aceito ⇒ `409`.
8. **Entrada hostil:** nomes com `<script>`, controle, 10 KiB, MAC malformado, subtipo desconhecido, campo extra ⇒ recusa/remoção com vocabulário fechado.
9. **AGENT:** tabela LLDP da persona ⇒ registro canônico; passeio cortado ⇒ `complete=false`; tabela com 513 ⇒ `neighbors_over_limit`; modelo sem a capacidade ⇒ recusa; **somente leitura** (nenhum `set`).
10. **Mutações (8):** filtro de organização no nó; ordem canônica do par; manual sobrescrito; detecção de conflito; derivação de obsolescência; conferência do grant por ativo no `refresh`; ativo do relatório = ativo do job; gatilho de proveniência.

### Dependências e riscos

Depende de 03-T12/T13/T14 (pipeline e agendas), 03-T3 (capacidade), T2 (nada técnico; ordem). Nenhuma dependência nova. **Riscos:** (a) vizinhos em sessão-texto exigem a extensão aditiva do modelo (Pergunta 9b); até lá só SNMP LLDP-MIB, e `neighbors` quase não tem persona de laboratório (03-T19), então a fidelidade da topologia no laboratório depende do que os simuladores publicam (roadmap 3.5); (b) LLDP/CDP costumam estar desligados ou limitados por fabricante: o grafo mostra o que há, com idade; (c) 1.000+ nós é hipótese a medir (T6/T11); (d) `inferred` sem regra pode frustrar a expectativa de "enlaces completos" (Pergunta 9a).

### Migrações

SERVER `0430` (implementação), `0431` (correção da revisão); `0432–0439` livres. AGENT `0035–0039` **reservadas e vazias**.
