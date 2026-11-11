> Parte do [CONTRATO-OND-05](../CONTRATO-OND-05.md) (índice, matriz de permissões, regras transversais e perguntas abertas). Um arquivo por tarefa: trilhas paralelas editam arquivos diferentes. **Rascunho (05-T1, revisto em 05-T1b). Revisão do Sênior obrigatória (RLS, isolamento entre organizações, entrada de rede não confiável).**

## Descoberta no SERVER (05-T2)

Fontes: ARQUITETURA ("Descoberta: organização define CIDRs/endereços permitidos, AGENT, protocolos, credenciais, portas, concorrência e janela. Não há varredura automática de redes não cadastradas... Resultados são candidatos com proveniência; associação/criação no inventário passa por operador autorizado... Endereços sobrepostos de organizações distintas não fundem ativos. Identidade usa evidências como serial/chassis e identificadores dos protocolos, preservando ambiguidades"), roadmap 3.5 (T2: "CIDR fora do escopo bloqueado também com pacote forjado; IPs sobrepostos de organizações não fundem; ambiguidade preservada; grant exigido"), P-51 (provisório, Pergunta 2 do índice), [05-T0](05-T0-protocolo.md) (mensagens, *minor*), DEC-022/030/071/074/075/105/118/126 #4/131, 03-T13 (jobs: lease, fencing, `authorized_until`), 03-T9/T10 (credenciais), 02-T13 (pacote assinado), CONTRATO-INVENTARIO (criação de ativo). Código novo: `Tarantula-SERVER/src/discovery.rs` (domínio), `discovery_api.rs` (REST), migração `0400_discovery.sql` (`0401` é a correção), `tests/discovery.rs`; crate compartilhada `crates/contracts/src/cidr.rs` (**uma** implementação de CIDR/negação usada pelo SERVER e pelo AGENT; `std::net::Ipv4Addr` e aritmética de `u32`, sem crate nova) e o *codec* `discovery_result.rs`.

### O que é

O administrador cadastra **escopos** (o que **pode** ser sondado, por qual AGENT, com quais protocolos e limites). Uma pessoa **com grant** pede uma **execução** sobre alvos dentro de um escopo. O AGENT sonda e devolve **candidatos** (um por IP, com a evidência observada). Uma pessoa com `discovery.triage` + `asset.create` os **registra** no inventário (ou os ignora). Nada varre sozinho: não há execução agendada na v1 e nenhuma rede não cadastrada é tocada.

### Escopo (`discovery_scopes`) e revisões imutáveis

Campos de cada **revisão** (a revisão é imutável; alterar é a próxima revisão; remover é uma lápide; o `id` nunca é reutilizado): `name` (único na organização, sem caixa), `site_id` (opcional, FK composta ao site), `agent_instance_id` (o AGENT que sonda; deve estar vinculado e ativo na organização), `allow` (≤ 64 CIDRs), `exclude` (≤ 256 CIDRs), `tcp_ports` (≤ 16, 1–65535), `protocols` (`icmp`, `tcp`, `ssh_banner`, `telnet_banner`, `snmp`: vocabulário fechado), `snmp_credentials` (≤ 3 perfis, **finalidade própria `discovery`** (M7), tipos `snmp_v3` ou, só com `allow_snmp_v2c`, `snmp_v2c`), `allow_snmp_v2c` (padrão **false**: a *community* v2c trafega em claro para todo host que responder), `window` (opcional: dias da semana e início/fim em UTC), `max_hosts` (≤ 4.096), `rate_hosts_per_second` (≤ 50), `concurrency` (≤ 64) (P-51; Pergunta 2). Estado do escopo: `enabled` \| `disabled` \| `removed`. O escopo **só** vale no AGENT pelo **pacote assinado**: o pacote da organização leva `DiscoveryScopeEntry` (estado, `allow`, `exclude`, portas, protocolos, referências de credencial, janela, limites) **apenas** dos escopos `enabled` daquele AGENT; `disabled`/`removed` viram *tombstone*; organização suspensa emite pacote vazio (DEC-071).

**Credencial de descoberta (M7):** a credencial SNMP de um escopo é de **finalidade `discovery`, separada** dos perfis de coleta (`asset`): o administrador cria um perfil só para varredura, de privilégio mínimo (leitura). Reutilizar o perfil de coleta de um ativo numa varredura enviaria a *community*/credencial do equipamento a **todo host vivo da faixa**, inclusive os não cadastrados. A tela de escopos (T10) mostra o aviso fixo "a credencial de descoberta é apresentada a todos os hosts vivos do escopo, inclusive não cadastrados; use uma credencial dedicada e somente leitura". A finalidade nova é um acréscimo ao vocabulário de `credential_profiles` (03-T9/T10): o gancho é do Integrador e o perfil `asset` ou de outra finalidade é recusado (`credential_not_allowed`).

**Validação (rejeita com `422` de código estável):** CIDR inválido (`cidr_invalid`); IPv6 (`ipv6_unsupported`); faixa fora de RFC 1918 e 100.64.0.0/10 (`range_not_private`, Pergunta 7); faixa que cruza a **lista de negação fixa** (`contracts::cidr::HARD_DENIED`: 0.0.0.0/8, 127.0.0.0/8, 169.254.0.0/16, **100.100.100.200/32** (metadados de nuvem dentro de 100.64.0.0/10; L3), 224.0.0.0/4, 240.0.0.0/4, 255.255.255.255: nunca sondável, mesmo se um administrador pedir) (`range_denied`); contagens acima dos tetos (`too_many_entries`); porta inválida; credencial de outra finalidade/organização/tipo ou excluída (`credential_not_allowed`); `agent_not_bound`; limite acima do teto (`limit_over_ceiling`); `site_not_found`. As regras valem na API **e** por `CHECK`/gatilho no banco (o dono do schema também as encontra).

### Execução (`discovery_runs`) e estados

Uma execução liga a **um job** da tabela `jobs` (tipo `discovery.run`, `payload` só com o id; lease, *fencing* e cancelamento no molde de 03-T13) e guarda o domínio: `scope_id`, `scope_revision`, `targets` (CIDRs do pedido), `effective_hosts` (endereços únicos de `targets` menos `exclude`, calculados em Rust por aritmética de intervalos), `state`, `progress`, `summary` (contagens: sondados, vivos, candidatos, `sanitized_fields`, `icmp_unavailable`, recusas), `grant_id`, `authorized_until`, `requested_by`, `wait_reason`.

`queued` → `running` → `completed` \| `partial` (parou cedo por janela fechada, prazo de 30 min ou limite do AGENT, com resultados guardados e motivo) \| `failed` (inclui `agent_lost` com lease vencida, `agent_out_of_scope` e `scope_changed`: o AGENT achou no pacote revisão do escopo **maior** que a pedida, L6; o pedido foi autorizado sobre a revisão antiga e a pessoa o refaz sobre a nova) \| `cancelled` (resultados parciais **mantidos**) \| `expired` (não iniciada em 24 h). Finais imutáveis (gatilho). `wait_reason` visível: `agent_outdated` (o AGENT da sessão não negociou o *minor* de descoberta; T0, H2), `waiting_agent`, `waiting_package` (o AGENT ainda não confirmou a revisão do pacote que contém o escopo; mesma fonte de "pacote atual" que `agent_serves_asset` usa em 0160), `waiting_window`, `waiting_slot` (uma execução por AGENT por vez; fila FIFO). Execução de leitura **não** gera `uncertain`: refazer é inofensivo.

**Despacho:** rotina **nova** `discovery_dispatch_candidates(...)` (SQL), somada a `dispatch.rs`; **não** substituir `dispatch_candidates` (0160, 0161, 0230: [LICOES](../../desenvolvimento/LICOES-REVISAO.md) 12). Autorização aceita conserva a validade (DEC-071): `authorized_until` é a validade do grant no aceite; execução nunca é despachada depois dela (fecha `authorization_expired`). Exceção declarada (Pergunta 11): em organização suspensa o pacote é vazio, a execução **não iniciada** espera e o AGENT a recusaria; a **iniciada** termina.

**Mensagens (aditivas; definidas e numeradas pelo [05-T0](05-T0-protocolo.md), não por esta tarefa):** `JobAssignment.kind = "discovery.run"` com `DiscoveryAssignment{run_id, scope_id, scope_revision, targets[] (≤ 64 CIDRs), tcp_ports[], protocols, max_hosts, rate, concurrency, deadline_seconds}` (**proposta**: o AGENT a **cruza com o pacote**; ver T3); resultado em quadros `AgentFrame.discovery_result` `{organization_id, job_id, fencing_token, seq, payload}` (lote **idempotente por `(run, seq)`**, ≤ 200 hosts e ≤ 128 KiB por lote), `payload = TARANTULA_AGENT_DISCOVERY_V1\n` + JSON; encerra com `JobFinish` (resumo). O SERVER responde `JobReply` (`OK`, `STALE`, `REJECTED`, `UNAVAILABLE`, `CANCEL_REQUESTED`).

**Evidência (vocabulário fechado, tamanhos com teto; campo desconhecido ⇒ lote recusado):**

| Campo | Regra |
|---|---|
| `ip` | IPv4 **dentro dos alvos efetivos da execução** |
| `via`, `latency_ms` | `icmp`/`tcp`; 0–60000 |
| `ports` | ⊆ portas da execução |
| `ssh_banner`, `telnet_banner` | texto ≤ 255 / ≤ 512 bytes, **sem controle** |
| `snmp` | `version` (`v2c`\|`v3`), `credential_id` ⊆ escopo, `sys_object_id` (OID), `sys_descr` ≤ 512, `sys_name` ≤ 128, `serial` ≤ 64, `chassis_id` ≤ 64 |
| `mac`, `mac_source`, `oui_vendor`, `oui_version` | MAC do cache de vizinhos do SO (`mac_source = os_neighbor_cache`), **não verificado** (proxy ARP): é evidência, **nunca** critério de identidade |

Caracteres de controle em campos de texto são **removidos** pelo SERVER e contados em `sanitized_fields` (visível no resumo); campo acima do teto recusa o lote (nunca é cortado em silêncio, LIÇÕES 6). Evidência é **dado**: não escolhe modelo, comando nem destino.

### Candidatos, identidade e deduplicação

`discovery_candidates` (uma linha **viva por (organização, AGENT do escopo, IP)**, M5: dois sites da **mesma** organização com a mesma faixa privada (por exemplo `10.0.0.0/24` em cada um, sondados por AGENTs distintos) dão linhas **separadas**, e a mesma faixa em duas organizações idem, nunca fundidas; alternativa equivalente que o Pleno pode escolher se o modelo de dados o pedir: (organização, site, IP) com escopo sem site tratado como um "site" próprio): `state` (`new`, `known`, `ambiguous`, `ignored`, `registered`), `match_kind`, `matched_asset_ids`, `registered_asset_id`, `first_seen_at`/`last_seen_at` (instante central), `seen_count`, `evidence` (a última, ≤ 8 KiB), `identity_changed_at`, `revision` (ETag). `discovery_observations` é **trilha append-only** (candidato, execução, lote, evidência, instante central; retenção 90 d, provisória). `discovery_batches` registra `(organização, execução, seq)` para a idempotência.

**Regras de correspondência com o inventário** (dentro da organização, por RLS e FK composta; recalculadas **sob trava** no registro): forte 1: `serial` normalizado (aparar, maiúsculas, sem espaços) igual a `assets.serial_number` normalizado; forte 2: `chassis_id` igual ao fato `chassis_id` do ativo, **se existir**; fraca: IP igual a `assets.management_ip` **restrita ao site do escopo** (M5: só ativos do mesmo `site_id` do escopo; escopo sem `site_id` só casa com ativos sem site; **nunca** com ativo de outro site, pois a mesma faixa privada se repete entre sites). **Pendência L10:** o fato `chassis_id` **não existe em lugar algum do SERVER** (busca em `.rs`/`.sql` de `Tarantula-SERVER`, 11/11/2026: nenhuma ocorrência): a regra forte 2 fica **inerte** até a coleta de fatos o trazer (dependência explícita **05-D1** do índice); os testes usam **fixture** que grava o fato e **declaram** a limitação ("regra forte 2 provada com fixture; inerte em produção até 05-D1"). Resultado: **`known`** só com **exatamente um** ativo por regra forte e nenhum outro ativo por regra alguma; **`ambiguous`** se mais de um ativo, se forte e fraca apontam ativos diferentes, ou se só há correspondência fraca (`ip_only`: IP é reutilizado, não identifica); **`new`** sem correspondência. Nada se vincula automaticamente. Um IP que passa a mostrar `serial`/`chassis` diferentes dos guardados marca `identity_changed_at` (o candidato volta a `new`/`ambiguous` se não estava `registered`; se estava `registered` mantém o vínculo e o sinaliza).

**Registro** (`POST discovery-candidates/{id}/register`, `{resolution: "create"\|"link", asset: {...}\|asset_id, acknowledge_ambiguity?}`, `Idempotency-Key`, `If-Match`): `create` reutiliza o caminho de criação de ativo (`assets.rs`, na **mesma transação**): `management_ip` = IP do candidato, `serial_number` se a evidência o trouxe e a pessoa confirmou, `site_id` = o do escopo se omitido; hostname único por organização (`409 hostname_taken`); recusado em `known` (`409 already_known`: use `link`) e em `ambiguous` sem `acknowledge_ambiguity: true`. `link` associa o candidato a **um** ativo de `matched_asset_ids` e **preenche só campos vazios** (`serial_number`, `management_ip`), devolvendo `filled[]`; nunca sobrescreve. **Idempotente por candidato:** índice único em `registered_asset_id`; a segunda chamada (mesma chave ou outra, mesma resolução) devolve `200` com o **mesmo** ativo; corrida de duas chamadas dá um único ativo.

### API (sob `/api/v1/organizations/{o}/`)

| Rota | Capacidade | Efeito |
|---|---|---|
| `GET discovery-scopes`, `GET discovery-scopes/{id}` | `discovery.read` | lista/detalhe (cursor; ETag); sem referências secretas. **Operador: só escopos cujo site é coberto por um grant `discovery.run` seu** (L4; ver "Leitura do Operador") |
| `POST discovery-scopes`; `PUT discovery-scopes/{id}`; `DELETE discovery-scopes/{id}` | `discovery_scope.manage` | criar; **nova revisão** (`If-Match`); lápide (`If-Match`); `Idempotency-Key` |
| `POST discovery-runs` | `discovery.run` (grant; alvo = escopo) | `{scope_id, targets[], tcp_ports?, protocols?}` ⊆ escopo; `Idempotency-Key`; `202` com o recibo (`id`, `state: queued`); `422 target_out_of_scope`, `422 over_host_limit`, `429 discovery_limit_reached` (2 ativas por organização, 1 por escopo), `409 scope_disabled` |
| `GET discovery-runs`, `GET discovery-runs/{id}` | `discovery.read` | cursor; estado, progresso, `wait_reason`, resumo, instantes |
| `POST discovery-runs/{id}/cancel` | quem pediu **ou** `discovery_scope.manage` | `If-Match`; idempotente; só aborta o que ainda não terminou |
| `GET discovery-runs/{id}/candidates`, `GET discovery-candidates`, `GET discovery-candidates/{id}` | `discovery.read` | cursor; filtros `state`, `scope`, `run`, faixa de IP; detalhe com até 20 observações |
| `POST discovery-candidates/{id}/ignore`, `…/restore` | `discovery.triage` | `If-Match`; `Idempotency-Key` |
| `POST discovery-candidates/{id}/register` | `discovery.triage` + `asset.create` (`create`) ou `asset.update` (`link`) | como acima |

`401` → `404` → `403` → `400`; `404` também para escopo/execução/candidato de outra organização. **Leitura do Operador (L4).** `discovery.read` do Operador é limitado pelo **site do grant**: vê escopos, execuções e candidatos apenas dos escopos que algum grant `discovery.run` **seu e vigente** cobre (grant de organização cobre todos; de `site`, os do site; sem grant, lista vazia e `200`, não `403`; um candidato é visível se **alguma** observação veio de execução de escopo coberto). Administrador global e da organização veem tudo. **Incoerência Leitor × candidatos (L4):** o Leitor não vê candidatos (reconhecimento de rede), mas vê pela topologia os **nós vizinhos não gerenciados** (nome, chassis, endereço), que são o mesmo tipo de informação; o contrato adota, provisório (Pergunta 8), mostrar ao Leitor o vizinho não gerenciado **sem endereço de gestão e sem chassis** (T5, S5-14).

**`Target` novo em `authorization.rs`** (o Integrador): variante de **escopo de descoberta** (organização + `site_id` opcional): um grant de escopo `organization` cobre todo escopo; um grant `site` cobre os escopos daquele site; um grant `tag`/`asset` **não** cobre escopo de descoberta (não há ativo); a variante nunca é satisfeita por "grant de qualquer escopo" (como `Target::Organization` só serve de portão e nunca basta para agir). Capacidades novas: `discovery_scope.manage`, `discovery.read`, `discovery.triage` (matriz no índice).

### Matriz (T-04)

| Capacidade | Admin. global | Admin. org. | Operador | Leitor |
|---|---|---|---|---|
| `discovery_scope.manage` | A* | A | — | — |
| `discovery.read` | A | A | A† | — |
| `discovery.run` (iniciar) | G | G | G | — |
| `discovery.triage` + `asset.create`/`asset.update` | A | A | A | — |

† limitado pelo site dos grants `discovery.run` do próprio Operador (L4). Cancelar: quem pediu ou administrador. Ninguém concede grant a si mesmo (01R-T5).

**Contas de serviço (DEC-131 #3; M9):** `GET` de escopos, execuções, candidatos e resultados declara `x-service-access: role` (a conta `operator` lê o que o papel dela ∩ os escopos do token ∩ os grants atuais do **dono** permitem; `reader` não tem `discovery.read`); **`POST discovery-runs`, `…/cancel`, `…/ignore`, `…/restore` e `…/register` declaram `x-service-access: denied`** (token não varre rede nem registra ativo). O gerenciamento de escopo é de administrador e a conta nunca é Administrador. Prova com controle positivo (sessão humana igual ⇒ aceita).

### Auditoria (DEC-105: ids, contagens e códigos; **nunca** banner, `sysDescr` ou evidência bruta)

`discovery_scope.created\|updated\|removed` (`scope_id`, revisão), `discovery.run_requested\|started\|completed\|partial\|failed\|cancelled\|expired` (`run_id`, `scope_id`, `target_count`, `host_count`, `grant_id`), `discovery.result_out_of_scope` (`run_id`, contagem), `discovery.candidate_ignored\|restored\|registered\|linked` (`candidate_id`, `asset_id`, `resolution`). Chaves novas em `DETAIL_KEYS` (`audit_read.rs:57`): `scope_id`, `run_id`, `candidate_id`, `target_count`, `host_count`, `resolution`, `refusal_code`. Eventos de outbox: `discovery.run_finished`, `discovery.candidate_registered` (≤ 64 KiB).

### Dados (migração 0400)

`discovery_scopes`, `discovery_scope_revisions` (imutável; guarda no molde de `schedule_revisions_guard`), `discovery_runs` (FK composta a `jobs`; gatilho que reconfere **contenção em escopo e limite de hosts** na inserção, 2ª camada), `discovery_candidates` (único por (organização, `agent_instance_id`, `ip`), M5; tipos `inet`/`cidr` do PostgreSQL), `discovery_observations`, `discovery_batches`. RLS `FORCE`, `PTA20` em toda rotina, `SECURITY DEFINER` com `search_path` fixo e `REVOKE … FROM PUBLIC`, runtime sem `UPDATE`/`DELETE` em trilha. Rotinas: `discovery_scope_save`, `discovery_run_create`, `discovery_ingest_batch`, `discovery_register_candidate`, `discovery_dispatch_candidates`, `discovery_expire_runs` (item a item), `discovery_purge`. Pacote: `operation_package.rs` ganha `discovery_scopes` (campo aditivo `= 23`).

### Invariantes de segurança

- **S2-1** Escopo: IPv4, faixa privada, fora da lista de negação, tetos respeitados; na API **e** no banco.
- **S2-2 (3 camadas)** Alvo de execução ⊆ `allow` do escopo e `effective_hosts ≤ min(max_hosts, 4.096)`: API (`422`), gatilho do banco (inclusive pelo dono) e AGENT (T3, com o pacote). Cada camada tem mutação isolada.
- **S2-3** Grant `discovery.run` exigido de **todos** os papéis (DEC-126 #4), recalculado sob trava no aceite; `authorized_until` guardado; nunca despachada depois dele.
- **S2-4 (M5)** Isolamento: candidato único por (organização, AGENT do escopo, IP); a mesma faixa em duas organizações **ou em dois sites da mesma organização** nunca funde; correspondência fraca por IP só com ativo do mesmo site; nenhuma rotina consulta sem organização.
- **S2-5** Resultado: lease/`fencing` como em 03-T13 (relatório de outro AGENT, de outra execução ou de ficha antiga recusado; o do certo, aceito); todo `ip` dentro dos alvos efetivos, senão o lote é recusado e a execução **falha** (`agent_out_of_scope`) com auditoria; lote idempotente por `(run, seq)`; vocabulário fechado, teto de tamanho, controle removido e contado.
- **S2-6** Ambiguidade explícita: nada vincula sozinho; só correspondência forte única dá `known`; só IP dá `ambiguous`; `register` recalcula sob trava.
- **S2-7** Registro idempotente: único por candidato; corrida dá um ativo; `create` recusado em `known`.
- **S2-8** Evidência é dado: nunca seleciona modelo, comando, destino ou texto de auditoria; a WEB a mostra como texto.
- **S2-9** Estados em duas camadas; finais e `registered` imutáveis; observações sem `UPDATE`/`DELETE` para o runtime.
- **S2-10** Cancelar: idempotente, mantém o que já chegou.
- **S2-11** Limite excedido sempre visível: `422 over_host_limit`, `429 discovery_limit_reached`, lote acima do teto recusado; nada cortado em silêncio.
- **S2-12** Suspensão: execução não iniciada não é despachada (pacote vazio); a iniciada termina (exceção declarada a DEC-071, Pergunta 11).
- **S2-13 (M7)** SNMP v2c só com `allow_snmp_v2c`; credenciais só de **finalidade `discovery`** e tipo SNMP (perfil de coleta recusado); aviso na tela; nenhum segredo em resultado, auditoria ou resposta.
- **S2-14** Pacote: só escopos `enabled` do AGENT; *tombstone* ao desativar/remover; `id` nunca reutilizado.
- **S2-15 (L4)** `discovery.read` do Operador limitado ao site dos grants `discovery.run` dele; sem grant, vazio.
- **S2-16 (H2, L6)** Execução só é despachada a AGENT com o *minor* negociado (senão `agent_outdated`); revisão do escopo no pacote maior que a pedida ⇒ `scope_changed`.

### Provas exigidas

`tests/discovery.rs` com `TARANTULA_TEST_REQUIRE_DB=1`, dono NOSUPERUSER, papel runtime sem LOGIN; cada recusa com **controle positivo** no mesmo cenário.

1. **Escopo forjado (roadmap):** `POST` com alvo fora do `allow` (JSON montado à mão, CIDR vizinho, `/0`, alvo que **contém** o escopo, alvo parcialmente fora, alvo dentro **mas** na exclusão — este **é** aceito e a exclusão tirada da contagem): `422`; `INSERT` direto em `discovery_runs` fora do escopo pelo runtime **e** pelo dono ⇒ gatilho recusa; resultado do AGENT com IP fora dos alvos ⇒ lote recusado, execução `failed`, auditoria.
2. **Isolamento:** a mesma faixa em duas organizações dá dois candidatos distintos, sem fusão; **a mesma faixa em dois sites da mesma organização (AGENTs distintos) dá dois candidatos**, e um candidato do site A **não** casa por IP com o ativo do site B (M5; controle: com o ativo do mesmo site, casa como `ip_only`/`ambiguous`); um grant/escopo/execução/candidato da organização B por id ⇒ `404`; RLS provada como runtime e como dono.
3. **Grant:** sem grant (Administrador global e da organização incluídos), grant `tag`/`asset` não cobre escopo, grant `site` cobre só o seu site, grant vencido, grant do operador alheio; a matriz T-04 completa. **Leitura do Operador (L4):** com grant do site A lista só escopos/execuções/candidatos do site A (os do site B não aparecem e por id dão `404`); sem grant lista vazia; Administrador vê todos (controle). **Token de serviço:** `POST discovery-runs` e `register` ⇒ `403 service_token_not_allowed`; `GET` de escopos com token `operator` e grant do dono ⇒ `200`.
4. **Limites:** `effective_hosts` = 4.096 aceita e 4.097 recusa (`422`); 64/65 CIDRs; 256/257 exclusões; 16/17 portas; 3/4 credenciais; terceira execução ativa da organização ⇒ `429`; lote de 200/201 hosts e 128 KiB/acima; nada foi perdido nas recusas.
5. **Candidatos e dedup:** `known` (serial igual), `ambiguous` (dois ativos com o mesmo serial; serial de A e IP de B; só IP), `new`; serial com caixa/espaços diferentes; **ambiguidade preservada** após novas observações; `identity_changed_at`; `register` com corrida de duas chamadas; `create` em `known` recusado; `link` preenche só vazios.
6. **Estados e cancelamento:** cada transição proibida por SQL direto e pelo dono; cancelar execução em andamento mantém os candidatos já recebidos; `expired` sem AGENT; lease vencida ⇒ `failed(agent_lost)` sem apagar resultados.
7. **Segredo e evidência hostil:** perfil de finalidade `asset` como credencial de escopo ⇒ `422 credential_not_allowed` (finalidade `discovery` ⇒ aceita: controle); `community`/senha plantadas (credencial do escopo) ⇒ varredura de **todas** as tabelas, respostas e auditoria **acha** o marcador quando plantado de propósito e não o acha no uso normal; banner com `<script>`, controle e 4 KiB ⇒ texto/removido/recusado conforme o vocabulário; campo desconhecido ⇒ lote recusado.
8. **Migração:** `migrations_checksums` e `migrate` duas vezes.

**Mutações (8; quebrar, ver falhar, restaurar, conferir por hash):** (1) faixa privada; (2) contenção em escopo na API; (3) contenção no gatilho; (4) filtro de organização/AGENT/site no *upsert* e na correspondência de candidato (fusão entre organizações ou sites); (5) verificação do *fencing* no resultado; (6) idempotência de lote `(run, seq)`; (7) regra forte × fraca (`known` só por IP); (8) cobertura de escopo pelo grant `tag`.

### Dependências e riscos

Depende de **T0 (protocolo)**, 01R-T5 (grants), 02-T13 (pacote), 03-T9/T10 (credenciais; **finalidade nova `discovery`**, M7; **ponto a conferir:** a entrega de credencial ao AGENT só cobre perfis referenciados pelo pacote por ativo; o escopo de descoberta precisa que a referência de perfil por escopo conte, e `credential_profiles` não pode excluir perfil usado por escopo ativo: `409 credential_in_use`; ganchos em arquivos de 03-T9/T10, do Integrador), 03-T13 (jobs, lease). Nenhuma dependência nova. Riscos: reconhecimento de rede por quem tem grant (mitigado por escopo, limites, auditoria e porque o candidato é visível só a quem tem `discovery.read`); `community` v2c em claro (desligada por padrão); a correspondência por `chassis_id` **não existe** até a dependência **05-D1** (L10: o fato não existe no SERVER; 03-T19 o menciona só para Junos); IPv6 e faixas públicas ficam fora (Pergunta 7); dimensionamento não medido (DEC-015).

### Migrações

SERVER `0400` (implementação), `0401` (correção da revisão); `0402–0409` livres.
