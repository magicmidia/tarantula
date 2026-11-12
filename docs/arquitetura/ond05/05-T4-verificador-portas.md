> Parte do [CONTRATO-OND-05](../CONTRATO-OND-05.md) (índice, matriz de permissões, regras transversais e perguntas abertas). Um arquivo por tarefa: trilhas paralelas editam arquivos diferentes. **Rascunho (05-T1, revisto em 05-T1b). Revisão do Sênior: sim (alvo fora de escopo; protocolo novo).**

## Verificador de portas (05-T4)

Fontes: roadmap 3.5 ("verificador de portas: TCP connect a partir do AGENT, apenas dentro de escopo"; teste: "alvo fora de escopo recusado; timeout"), mockup (`Tarantula App.dc.html`, ferramenta **Verificador de portas**: campo "Host ou IP", portas 22, 23, 80, 443, 161, 830 e 8443, resultado Aberta / Fechada / Filtrada, contadores, "Verificar *n* portas"), [05-T0](05-T0-protocolo.md) (mensagens, `management_address`), [05-T2](05-T2-descoberta-server.md) e [05-T3](05-T3-descoberta-agente.md) (escopo, `Scope::permit`/`Permitted`, semáforo de sondas), DEC-071/074/126 #4. Código novo: `Tarantula-SERVER/src/port_checks.rs`, `port_checks_api.rs`, migração `0420_port_checks.sql` (`0421` é a correção), `tests/port_checks.rs`; AGENT `src/port_check.rs` (reutiliza o portão de T3; **sem** migração própria), `tests/port_check_gate.rs`.

### O que é

Dada **uma** máquina e até 16 portas TCP, o AGENT tenta `connect()` a cada porta e devolve `open`, `closed`, `filtered` ou `unreachable`. É uma **operação do AGENT sobre a rede** e por isso exige o grant `discovery.run` (DEC-126 #4), como a descoberta. **Só TCP:** o mockup lista a porta 161 (SNMP, UDP) junto das demais; o verificador a testa **como TCP** e a tela explica que SNMP é UDP e é verificado pela descoberta/coleta (afastamento do mockup, registrado em T10). Sem SYN bruto, sem ICMP, sem varredura de faixa (para faixa, use a descoberta).

### Alvo e autorização (duas formas, ambas verificadas três vezes; **as duas exigem contenção num escopo de descoberta**, H4)

| Forma | Corpo | Alvo autorizado quando | AGENT |
|---|---|---|---|
| **`scope`** | `{scope_id, ip, ports[]}` (**`scope_id` no corpo**, L5: o escopo cujo grant cobre e que contém o IP; sem ele a decisão seria "qualquer escopo que sirva" e o `scope_id` do `PortCheckAssignment` não teria origem) | o IP está em um `allow` e fora dos `exclude` de um escopo **habilitado** da organização cujo grant `discovery.run` **cobre** (escopo `organization` ou `site` do escopo); fora da lista de negação fixa | o do escopo; confere o escopo no **pacote** (T3) |
| **`asset`** | `{asset_id, ports[]}` | grant `discovery.run` cobre o **ativo** (qualquer escopo de grant: organização, site, tag, ativo); o endereço é o `management_ip` **do inventário** (nunca do corpo; ativo sem IP literal ⇒ `422 asset_without_address`); **e** (H4) o endereço está em faixa **privada** (RFC 1918 ou 100.64.0.0/10), **fora** da lista de negação fixa (`HARD_DENIED`, com 100.100.100.200/32) **e contido** no `allow` (fora do `exclude`) de um **escopo de descoberta `enabled` do AGENT que serve o ativo**; o SERVER escolhe o escopo que contém o IP (o de menor `id`) e o grava no pedido (`scope_id`, `scope_revision`); sem escopo que o contenha ⇒ `422 asset_outside_discovery_scope` | o que serve o ativo; confere `AssetAssignment.management_address` do **pacote**, a faixa privada, a lista de negação **e a contenção no escopo do pacote** (revisão igual; senão `scope_changed`, T3/L6) |

Corpo com `ip` **e** `asset_id`, ou nenhum, ⇒ `400`. Em ambas: IPv4, fora da lista de negação (`range_denied`), organização ativa. **Por que a forma `asset` também exige escopo (H4):** o `management_ip` é editável por Operador (DEC-075) e a forma `asset` usaria o AGENT como origem de conexões TCP a **qualquer** IP que o inventário contenha (metadados de nuvem, serviços internos, hosts fora do que a organização autorizou varrer). Exigir faixa privada, lista de negação **no SERVER e no AGENT** e contenção num escopo que **um administrador** cadastrou (`discovery_scope.manage`) fecha o pivô: o grant por ativo sozinho não alcança fora do que o administrador declarou. **Campo aditivo do pacote (definido pelo T0):** `AssetAssignment.management_address` (o endereço de gestão **aprovado**, do SERVER; o T7/T8 o reutiliza). Sem o campo no pacote, a forma `asset` é recusada pelo AGENT (`refused_scope`).

### Estados e execução

`port_checks` (organização, `mode`, `scope_id`/`asset_id`, `ip`, `ports`, `requested_by`, `grant_id`, `authorized_until`, `state`, `results` jsonb, instantes por `clock_timestamp()`): `queued` (com `wait_reason` `waiting_agent` ou `agent_outdated`, H2/T0) → `running` → `completed` \| `failed` \| `cancelled` \| `expired` (**não iniciada em 10 min**, provisório: é ferramenta interativa). Finais imutáveis (gatilho). Liga-se a um job `port.check` da tabela `jobs` (lease, *fencing*; rotina nova `port_check_dispatch_candidates`, **sem** substituir `dispatch_candidates`; `dispatch.rs` as soma). Trabalho aceito conserva a validade do grant (`authorized_until`, DEC-071); AGENT offline ⇒ `queued` com `wait_reason = waiting_agent`. Execução interrompida (AGENT some) ⇒ `failed(agent_lost)`: refazer é inofensivo.

**Mensagens (aditivas):** `JobAssignment.kind = "port.check"` com `PortCheckAssignment{check_id, mode, scope_id, scope_revision, asset_id?, ip, ports[]}` (**`scope_id`/`scope_revision` sempre presentes**: nas duas formas o AGENT confere a contenção no escopo do pacote, L5/H4); resultado no `JobFinish.report` = `TARANTULA_AGENT_PORTCHECK_V1\n` + JSON `{check_id, ip, results: [{port, state, latency_ms}]}` (≤ 16 itens, vocabulário fechado: `open`, `closed` (RST), `filtered` (sem resposta em 2 s), `unreachable` (erro de rota/rede)). O SERVER confere que o `ip` e as portas são os do pedido e que o AGENT é o da ficha.

### Limites (escolhas do contrato; **provisórios**, DEC-015)

Até **16 portas** por verificação; *timeout* de conexão **2 s** por porta; até 4 portas em paralelo por verificação; **a sonda ocupa uma permissão do mesmo semáforo de 64** da descoberta (T3); 6 verificações por minuto por usuário e 2 ativas por organização (`429 port_check_limit_reached`); o resultado fica 30 d (Pergunta 17).

### API (sob `/api/v1/organizations/{o}/`)

| Rota | Capacidade | Efeito |
|---|---|---|
| `POST port-checks` | `discovery.run` (grant; alvo: escopo ou ativo) | `Idempotency-Key`; `202` com recibo (`id`, `state: queued`); `422 target_out_of_scope`, `422 asset_outside_discovery_scope`, `422 range_not_private`, `422 asset_without_address`, `422 range_denied`, `422 too_many_ports`, `429 port_check_limit_reached` |
| `GET port-checks`, `GET port-checks/{id}` | `discovery.read` (Operador limitado ao site dos grants dele, L4/T2) | cursor; estado, resultados, `wait_reason` |
| `POST port-checks/{id}/cancel` | quem pediu ou `discovery_scope.manage` | `If-Match`; idempotente |

`401` → `404` → `403` → `400`; `404` também para recurso de outra organização.

**Contas de serviço (DEC-131 #3; M9):** `POST port-checks` e `POST port-checks/{id}/cancel` declaram `x-service-access: denied` (`403 service_token_not_allowed`); os `GET` declaram `role` (conta `operator` com `discovery.read` do dono). Prova com controle positivo.

### Matriz (T-04)

| Capacidade | Admin. global | Admin. org. | Operador | Leitor |
|---|---|---|---|---|
| `discovery.run` (verificar) | G | G | G | — |
| `discovery.read` (ver resultados) | A | A | A | — |

### Auditoria e eventos

`port_check.requested` (`check_id`, `mode`, `target_ip`, `port_count`, `grant_id`), `port_check.completed\|failed\|cancelled\|expired`. Chaves novas em `DETAIL_KEYS`: `check_id`, `target_ip`, `port_count`. Nunca bytes recebidos, banner ou conteúdo. Sem evento de outbox obrigatório.

### Invariantes de segurança

- **S4-1 (3 camadas; H4 nas duas formas)** Alvo fora de escopo de descoberta/ativo sem grant recusado na **API** (`422`), no **banco** (gatilho em `port_checks`, também para o dono) e no **AGENT** (pedido forjado: `refused_scope`, **0 sockets**).
- **S4-2** O endereço da forma `asset` vem do inventário e do pacote, **nunca** do corpo; endereço diferente do `management_address` do pacote ⇒ recusa no AGENT.
- **S4-3 (L3)** Lista de negação fixa e exclusões absolutas (127/8, 169.254/16 incl. 169.254.169.254, **100.100.100.200/32**, 224/4, 240/4, 0/8, 255.255.255.255), a **mesma** implementação (`contracts::cidr::HARD_DENIED`) no SERVER, no AGENT (T3, T4, T8); faixa privada exigida também na forma `asset`.
- **S4-4** Só TCP `connect()`; sem UDP, ICMP, SYN, socket cru; ≤ 16 portas; sem varredura de faixa.
- **S4-5** Grant `discovery.run` de **todos** os papéis, recalculado sob trava no aceite; `authorized_until` respeitado.
- **S4-6** *Timeout* e limites: estouro é erro visível (`filtered`/`422`/`429`), nunca silêncio.
- **S4-7** Isolamento: organização B nunca vê nem alcança verificação da A.
- **S4-8** O resultado é dado limitado e de vocabulário fechado; nada do que o alvo envia é lido além do `connect`.
- **S4-9 (H4)** Forma `asset`: endereço privado, fora da negação e **contido num escopo `enabled` do AGENT que serve o ativo**, nas três camadas (API `422`, gatilho do banco, AGENT `refused_scope`); o grant por ativo não substitui o escopo.
- **S4-10 (M9)** Contas de serviço não iniciam nem cancelam verificação (`denied`).

### Provas exigidas

`tests/port_checks.rs` (banco, `TARANTULA_TEST_REQUIRE_DB=1`) e `port_check_gate.rs` (AGENT; espião de sockets; laboratório interno).

1. **Escopo (roadmap):** IP fora de qualquer escopo habilitado, no `exclude`, escopo desabilitado/removido, 127.0.0.1, 169.254.169.254, **100.100.100.200**, multicast, IPv6 ⇒ recusados (forma `scope` sem `scope_id`, ou com `scope_id` que não contém o IP, ⇒ `422`: L5); IP dentro do escopo e do grant ⇒ aceito (controle positivo). **Pedido forjado no AGENT** (IP fora do escopo do pacote, `asset` com endereço diferente do pacote, **`asset` com IP fora de qualquer escopo do pacote**): `refused_scope` com **0 conexões** (espião).
2. **Grant:** sem grant (Administrador global e da organização incluídos), grant `site` de outro site, grant de `tag` na forma `scope` (não cobre), grant de ativo na forma `asset` (cobre); a matriz T-04 completa e IDOR com a organização B.
3. **Forma `asset` (H4):** ativo com `management_ip` **público**, ou em 169.254.169.254/127.0.0.1/100.100.100.200, ou privado **mas fora de todo escopo de descoberta** do AGENT que o serve ⇒ `422` (e, forjado, `refused_scope` com 0 sockets); ativo com IP dentro de um escopo `enabled` do AGENT e grant por ativo ⇒ aceito (controle positivo); mesmo IP em escopo de **outro** AGENT ⇒ recusado; `management_ip` ausente/hostname ⇒ `422`; corpo com `ip` e `asset_id` ⇒ `400`; ativo de outra organização ⇒ `404`.
4. **Limites e tempo:** 16/17 portas; *timeout* de 2 s com tempo pausado ⇒ `filtered`; porta com RST ⇒ `closed`; porta aberta ⇒ `open`; semáforo de 64 compartilhado com a descoberta (uma descoberta cheia atrasa, não fura, a verificação); 7ª verificação no minuto ⇒ `429`.
5. **Estados:** transições proibidas por SQL direto e pelo dono; `expired` em 10 min sem AGENT.
6. **Persona de laboratório** (rede `--internal`): SSH 22, Telnet 23, porta fechada, porta que descarta.
7. **Mutações (7):** contenção em escopo na API; gatilho do banco; conferência do escopo/endereço no AGENT; lista de negação; exigência do grant na forma `asset`; limite de 16 portas; **contenção da forma `asset` num escopo de descoberta** (H4) removida.

### Dependências e riscos

Depende de **T0** (protocolo), T2 (escopo, pacote), T3 (`Scope`, `Permitted`, semáforo). Nenhuma dependência nova. Riscos: TCP não prova serviço (só alcance); porta 161 TCP é inútil para SNMP (documentado na tela); o AGENT é origem de tráfego (limites e escopo contêm).

### Migrações

SERVER `0420`, `0421` (correção); `0422–0429` livres. AGENT `0045–0046` **reservadas e vazias** (sem tabela local).


## Implementação, provado, não provado, dívidas (05-T4, 11/11/2026)

Trilha `dag`, slot `e3`. **Migrações do SERVER 0412** (implementação; `0413` fica para a correção da revisão do Sênior): a faixa que o Gerente deu à trilha é 0410–0419 e a 0410 foi tomada pelo gancho da credencial de escopo da T3, então a T4 usa 0412/0413 (o rascunho dizia 0420/0421). **AGENT: nenhuma migração** (sem tabela local; o resultado vai no `JobFinish`).

### O que entrou, por arquivo

- AGENT `src/port_check.rs`: `admit` (as duas formas contra o pacote assinado: escopo existente, habilitado e na revisão autorizada; forma `asset`: o `management_address` **do pacote** tem de ser o endereço do pedido e estar contido num `allow` do escopo, fora de `exclude` e da lista de negação; ≤ 16 portas) e `run` (um `connect()` por porta, 4 em paralelo, cada tentativa pelo portão `Scope::permit`, perguntado de novo depois da espera pela permissão do semáforo de 64 **compartilhado com a descoberta**; relatório `TARANTULA_AGENT_PORTCHECK_V1` com `open|closed|filtered|unreachable` e a latência). `src/jobs/port_check.rs`: a conversa (tempo comprovado, disco, pacote, escopo, `JobStart`, execução **dentro da sessão**, `JobFinish`; nada guardado localmente). `discovery_scope::scope_of_package`.
- SERVER `migrations/0412_port_checks.sql`: `port_checks` (história imutável; estado = projeção do job por `jobs_port_check_sync`, que também audita `port_check.completed|failed|cancelled|expired`), gatilho de INSERT que refaz **para o dono do schema também** a contenção (IPv4, fora da lista de negação, faixa privada, dentro de um `allow` da revisão corrente de um escopo habilitado e fora do `exclude`, AGENT do escopo; na forma `asset`: ativo vivo, endereço do inventário, AGENT que serve o ativo), RLS `FORCE`, rotinas `port_check_create` (grant sob trava para escopo ou ativo; 2 abertas por organização e 6 por minuto por pessoa), `port_check_dispatch_candidates` (rotina própria, filtra o *minor* na consulta), `port_check_record_result` (só para a verificação, o endereço e as portas pedidos, sob ficha corrente), `port_check_expire` (10 min sem ser entregue, autorização vencida, escopo mudou, AGENT perdido, prazo), `port_check_asset_scopes` e `port_check_asset_addresses`.
- SERVER `src/port_checks.rs` (despacho, fechamento do job com o relatório, supervisor), `src/port_checks_api.rs` (`POST|GET port-checks`, `GET|cancel port-checks/{id}`; `401 → 404 → 403 → 400`, idempotência, `If-Match`, cursor), OpenAPI (4 operações, `x-service-access: denied` no `POST` e no `cancel`, `role` nos `GET`; lint 0 violação), `service_routes.rs` (4 linhas), `audit_read.rs` (chaves `check_id`, `port_count`, `target_ip`), `operation_package.rs` (**preenche `AssetAssignment.management_address`** com o endereço do inventário de ativo que o AGENT serve, IPv4 literal; entra no conteúdo, então endereço trocado é pacote novo), `dispatch.rs`/`agents.rs`/`discovery.rs`/`discovery_api.rs` (campo `port_check` do `Assignment`, o despacho, o fechamento, a varredura; auxiliares de `discovery_api` ficaram `pub(crate)`).

### Decisões e afastamentos do rascunho (para o Gerente conferir)

1. **Capacidade: nenhuma nova.** A mensagem da tarefa citava `port_check.run`; o contrato (matriz T-04 do índice e este arquivo) diz que o verificador usa `discovery.run` (grant) e `discovery.read`. Segui o contrato: sem capacidade nova, sem mudar o `CHECK` das concessões. **Pergunta ao Gerente** se `port_check.run` era mesmo desejada (mudaria `operator_grants`, a matriz e a tela de concessões).
2. **Execução inline na sessão do AGENT** (no máximo alguns segundos: 3 s no Windows e 2 s no resto por porta, 4 em paralelo); sem tabela local. Verificação interrompida pela queda da sessão fica `failed(agent_lost)` e refazer é inofensivo.
3. **Taxa 6/min e 2 abertas são do SERVER** (por pessoa e por organização); no AGENT o limite é o semáforo de 64 compartilhado com a descoberta, não uma taxa por minuto.
4. **Relatório rejeitado falha a verificação** (`report_rejected`), como na descoberta; o SERVER compara o relatório com o pedido **dentro da rotina do banco** (a sessão do AGENT não lê `port_checks` por RLS).
5. **`If-Match` é sempre exigido no `cancel`** (como em `discovery-runs`; `428` sem ele), inclusive para verificação já final.
6. **`latency_ms`** só vem em `open` e `closed`. A porta 161 é testada como **TCP** (a tela deve dizer que SNMP é UDP: T10).
7. `list`/`get` do Operador seguem a cobertura da descoberta (`rev.site_id` dos grants `discovery.run` dele: um grant só de ativo não dá leitura).

### Provado (banco descartável com `TARANTULA_TEST_REQUIRE_DB=1`; AGENT em loopback)

SERVER `tests/port_checks.rs` (7): verificação dentro do escopo é despachada só a quem negociou o *minor* 5 (`agent_outdated` visível) e fecha com o relatório; relatório com porta a mais/a menos, outro endereço ou outra verificação é recusado e **falha** a verificação; endereço fora do escopo, no `exclude`, 127.0.0.1, 169.254.169.254, 100.100.100.200, multicast, 255.255.255.255, público e IPv6 recusados com o código estável e a mesma cena aceita o permitido; 16 portas passam e 17 não; `scope_id` ausente (L5), `ip` com `asset_id`, nenhuma forma, sem portas e porta fora da faixa dão 400; todo papel precisa de grant (Operador, Administrador da organização e Leitor sem grant: 403) e grant de tag ou de ativo não cobre escopo; forma `asset` com grant de **outro** ativo 403 e, com os três requisitos (endereço do inventário, privado, dentro de escopo habilitado do AGENT que serve o ativo), 202; ativo público, 169.254/127/100.100.100.200, privado fora de todo escopo, só no escopo de **outro** AGENT, hostname e sem endereço recusados; o banco recusa **ao dono** o INSERT fora do escopo, na lista de negação, público, de ativo sem AGENT que o sirva e de endereço que não é o do inventário, e recusa DELETE, UPDATE do que foi pedido, transição fora do grafo, gravar resultado fora de `running` e TRUNCATE; 2 abertas por organização e 6 por minuto por pessoa (429), cancelamento idempotente com `If-Match` (428 sem, 412 velho); isolamento: outra organização recebe 404 e lista vazia, e o Leitor 403. AGENT (`src/port_check.rs`, `src/jobs/discovery_tests.rs` com servidor gRPC real, pacote assinado e listeners de controle): as duas formas forjadas (fora do escopo, 169.254.169.254, 100.100.100.200, multicast, endereço diferente do pacote, ativo fora de todo escopo, ativo fora do pacote, 17 portas, escopo de outra revisão ou inexistente) recusadas com **zero** conexões e sem `JobStart`, cada uma com o controle positivo; resultado `open`/`closed` na ordem pedida; a verificação espera pelas permissões que a descoberta segura e **não fura** o semáforo.

### Mutações (8; quebrar, ver falhar, restaurar, conferir por hash; 11/11/2026)

Das 8, **7 mortas**; cada arquivo restaurado e conferido por SHA-256 (o script imprime `restored: true`). AGENT (`cargo test -p tarantula-agent --lib`): M1 o endereço da forma `asset` deixa de ser o do pacote (S4-2); M2 a contenção no escopo do pacote (`permit`) removida; M3 o semáforo de 64 compartilhado removido da verificação. SERVER (`verificar run --suites port_checks`): M4 a forma `asset` aceita qualquer escopo sem conter o endereço; M5 faixa privada e lista de negação deixam de valer na forma `asset` (a API); M7 o gatilho deixa de exigir que o AGENT do escopo sirva o ativo; M8 o resultado deixa de precisar cobrir exatamente as portas pedidas. (M4 e M5 também reprovaram `clippy`/`fmt` por causa da edição, mas a asserção do teste `the_asset_form_needs_the_address...` falhou nas duas.) **Sobrevivente: M6** (o gatilho deixa de exigir faixa privada): **redundância deliberada**, porque o `allow` de um escopo já é privado por gatilho próprio (0400), então um endereço contido em `allow` é privado e a API o recusa antes; não há como montar o caso pelo caminho legal.

### Execução (11/11/2026, `CARGO_TARGET_DIR=C:/tarantula-target-e3`)

`python -X utf8 tools/verificar.py run --afetados`: **FALHOU, passou 2.330, falhou 1, ignorado 3** (fmt e clippy `-D warnings` ok; `server/lib` 275, `server/compartilhado(91)` 1.093 passou e 1 falhou, `agent/lib` 239, `agent/compartilhado(51)` 483, `contracts` 89+20). A falha é `password_check::a_login_that_spends_the_code_during_the_remote_wait_wins_and_the_step_never_regresses` (401 sob a máquina carregada pelas outras suítes; **não toca em descoberta nem em verificação de portas**; reexecutada sozinha: `VERDE, passou 28`, e o mesmo teste já fora apontado como instável na T2). `python -X utf8 tools/verificar.py run --suites port_checks,migrations_checksums`: **VERDE, passou 15**. `python -X utf8 Tarantula-SERVER/tools/openapi_lint.py`: `0 violação(ões)` (171 caminhos, 243 operações). **`cargo test -p tarantula-api-client --test coverage`: FALHA (2 testes)**, como previsto: o cliente ainda não tem as 4 operações novas (integração do Gerente). Puladas (9) e impedidas (4) são as de laboratório/volume pequeno de sempre. **Não executado:** laboratório de personas, Linux, `cargo test --workspace` fora do `--afetados`.

### Não provado / dívidas

- **Fora do que foi pedido na prova 4:** o *timeout* de 2 s com tempo pausado, o `expired` em 10 minutos e a ficha de AGENT perdido **não têm teste** (o relógio do banco é `clock_timestamp()`; sem relógio injetável nem espera de 10 min). A rotina `port_check_expire` roda no supervisor mas só foi exercitada vazia. A prova de *timeout* no AGENT usa tempo real em loopback (porta fechada/aberta), não o pausado.
- `tests/port_check_gate.rs` (AGENT) **não existe como arquivo**: as provas do portão do AGENT estão em `src/port_check.rs` e `src/jobs/discovery_tests.rs` (precisam do pacote assinado instalado e do servidor gRPC de roteiro).
- Persona do laboratório (SSH 22, Telnet 23, porta que descarta): **não executada** (laboratório fora do ar; só loopback).
- Retenção de 30 d das verificações **não está ligada** a nenhum agendador (como `discovery_purge`).
- **`api-client`** (outra trilha) ainda não cobre as 4 operações novas: o teste de cobertura do OpenAPI do crate deve apontar as 4 (aditivo: uma área `port_checks`); WEB (tela do verificador) é da T10.
- O endereço de gestão só entra no pacote para ativo que o AGENT **serve** (status schedule ativo): ativo sem ele não tem forma `asset` possível (`422 asset_outside_discovery_scope`), coerente com o despacho de coleta.
- Revisão do Sênior: **pendente** (obrigatória: alvo fora de escopo, protocolo novo, pacote).

### Revisão do Sênior (migração SERVER 0413)

Correções aplicadas em 11/11/2026 (trilha `dg2`, slot `e3b`; 0412 é imutável). Cada uma com teste de controle positivo.

- **B3 (decisão do Gerente): forma `asset` e escopo de outro site.** O `management_ip` é editável por Operador (DEC-075). Sem esta regra um Operador com grant **só no site A** trocaria o IP do ativo (do site A) para um endereço do escopo do site B e o AGENT sondaria lá. Agora o escopo escolhido precisa ter `site_id` nulo, **ou** igual ao do ativo, **ou** ser coberto pelo grant (organização, ou site igual ao do escopo): na **API** (a escolha do escopo ignora os que não alcança; sem nenhum: `422 asset_outside_discovery_scope`) e no **banco** (gatilho `port_checks_guard`, também para o dono: `42501`). Testes: `a_grant_on_an_asset_never_reaches_the_scope_of_another_site_by_editing_its_address`, `the_database_refuses_the_scope_of_another_site_for_an_asset_unless_the_grant_covers_it`.
- **B4 (decisão do Gerente): janela e `tcp`.** O verificador respeita a **janela** do escopo (minutos UTC do dia, a mesma regra do despacho da descoberta) e exige `tcp` entre os protocolos do escopo, no **AGENT** (`Admitted::window` julgada por tempo comprovado: não comprovado adia, fora recusa `window_closed`; sem `tcp`, `agent_out_of_scope`) e no **banco** (`PTA49` janela fechada, `PTA48` sem `tcp`; a API devolve `422 scope_window_closed`/`422 scope_without_tcp`). As portas pedidas **não** precisam estar em `tcp_ports` do escopo (essas são as da descoberta). `port_check_asset_scopes` lista só escopos com `tcp`. `window_closed` entra nos códigos de falha que o SERVER lê da verificação. Testes: `the_scope_must_list_tcp_and_have_its_window_open_and_the_ports_need_not_be_its_own`; AGENT: `a_port_check_respects_the_window_of_the_scope_and_needs_tcp_in_its_protocols`, `the_scope_must_list_tcp_but_the_ports_asked_need_not_be_in_its_ports`. **Limite:** a janela é conferida na criação (banco) e na execução (AGENT); uma verificação aceita dentro da janela e despachada depois dela é recusada pelo AGENT (`failed(window_closed)`), não retida pelo SERVER (o `wait_reason` não tem valor de janela).
- **B5 porta repetida.** `400` com `errors.ports = duplicate_port` na API, `check_assignment` do contrato (`duplicate_port`; o AGENT recusa o pedido forjado) e o gatilho do banco (`42501`). Testes: `a_port_asked_twice_is_a_400_and_the_database_refuses_it_too`, `a_port_asked_twice_is_refused` (AGENT), `a_port_asked_twice_is_refused_and_distinct_ports_are_not` (contrato).

OpenAPI: só texto (descrição de `createPortCheck` e de `summary` das execuções); nenhum caminho, parâmetro ou esquema novo, então o `api-client` não muda (conferido por `cargo test -p tarantula-api-client --test coverage`).
