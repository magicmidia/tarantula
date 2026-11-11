> Parte do [CONTRATO-OND-05](../CONTRATO-OND-05.md) (índice, matriz de permissões, regras transversais e perguntas abertas). Um arquivo por tarefa: trilhas paralelas editam arquivos diferentes. **Rascunho (05-T1). Revisão do Sênior: sim (alvo fora de escopo; protocolo novo).**

## Verificador de portas (05-T4)

Fontes: roadmap 3.5 ("verificador de portas: TCP connect a partir do AGENT, apenas dentro de escopo"; teste: "alvo fora de escopo recusado; timeout"), mockup (`Tarantula App.dc.html`, ferramenta **Verificador de portas**: campo "Host ou IP", portas 22, 23, 80, 443, 161, 830 e 8443, resultado Aberta / Fechada / Filtrada, contadores, "Verificar *n* portas"), [05-T2](05-T2-descoberta-server.md) e [05-T3](05-T3-descoberta-agente.md) (escopo, `Scope::permit`/`Permitted`, semáforo de sondas), DEC-071/074/126 #4. Código novo: `Tarantula-SERVER/src/port_checks.rs`, `port_checks_api.rs`, migração `0420_port_checks.sql` (`0421` é a correção), `tests/port_checks.rs`; AGENT `src/port_check.rs` (reutiliza o portão de T3; **sem** migração própria), `tests/port_check_gate.rs`.

### O que é

Dada **uma** máquina e até 16 portas TCP, o AGENT tenta `connect()` a cada porta e devolve `open`, `closed`, `filtered` ou `unreachable`. É uma **operação do AGENT sobre a rede** e por isso exige o grant `discovery.run` (DEC-126 #4), como a descoberta. **Só TCP:** o mockup lista a porta 161 (SNMP, UDP) junto das demais; o verificador a testa **como TCP** e a tela explica que SNMP é UDP e é verificado pela descoberta/coleta (afastamento do mockup, registrado em T10). Sem SYN bruto, sem ICMP, sem varredura de faixa (para faixa, use a descoberta).

### Alvo e autorização (duas formas, ambas verificadas três vezes)

| Forma | Corpo | Alvo autorizado quando | AGENT |
|---|---|---|---|
| **`scope`** | `{ip, ports[]}` | o IP está em um `allow` e fora dos `exclude` de um escopo **habilitado** da organização cujo grant `discovery.run` **cobre** (escopo `organization` ou `site` do escopo); fora da lista de negação fixa | o do escopo; confere o escopo no **pacote** (T3) |
| **`asset`** | `{asset_id, ports[]}` | grant `discovery.run` cobre o **ativo** (qualquer escopo de grant: organização, site, tag, ativo); o endereço é o `management_ip` **do inventário** (nunca do corpo; ativo sem IP literal ⇒ `422 asset_without_address`) | o que serve o ativo; confere `AssetAssignment.management_address` do **pacote** |

Corpo com `ip` **e** `asset_id`, ou nenhum, ⇒ `400`. Em ambas: IPv4, fora da lista de negação (`range_denied`), organização ativa. **Campo aditivo do pacote criado aqui:** `AssetAssignment.management_address = 4` (o endereço de gestão **aprovado**, do SERVER; o T7/T8 o reutiliza). Sem o campo no pacote, a forma `asset` é recusada pelo AGENT (`refused_scope`).

### Estados e execução

`port_checks` (organização, `mode`, `scope_id`/`asset_id`, `ip`, `ports`, `requested_by`, `grant_id`, `authorized_until`, `state`, `results` jsonb, instantes por `clock_timestamp()`): `queued` → `running` → `completed` \| `failed` \| `cancelled` \| `expired` (**não iniciada em 10 min**, provisório: é ferramenta interativa). Finais imutáveis (gatilho). Liga-se a um job `port.check` da tabela `jobs` (lease, *fencing*; rotina nova `port_check_dispatch_candidates`, **sem** substituir `dispatch_candidates`; `dispatch.rs` as soma). Trabalho aceito conserva a validade do grant (`authorized_until`, DEC-071); AGENT offline ⇒ `queued` com `wait_reason = waiting_agent`. Execução interrompida (AGENT some) ⇒ `failed(agent_lost)`: refazer é inofensivo.

**Mensagens (aditivas):** `JobAssignment.kind = "port.check"` com `PortCheckAssignment{check_id, mode, scope_id?, scope_revision?, asset_id?, ip, ports[]}`; resultado no `JobFinish.report` = `TARANTULA_AGENT_PORTCHECK_V1\n` + JSON `{check_id, ip, results: [{port, state, latency_ms}]}` (≤ 16 itens, vocabulário fechado: `open`, `closed` (RST), `filtered` (sem resposta em 2 s), `unreachable` (erro de rota/rede)). O SERVER confere que o `ip` e as portas são os do pedido e que o AGENT é o da ficha.

### Limites (escolhas do contrato; **provisórios**, DEC-015)

Até **16 portas** por verificação; *timeout* de conexão **2 s** por porta; até 4 portas em paralelo por verificação; **a sonda ocupa uma permissão do mesmo semáforo de 64** da descoberta (T3); 6 verificações por minuto por usuário e 2 ativas por organização (`429 port_check_limit_reached`); o resultado fica 30 d (Pergunta 17).

### API (sob `/api/v1/organizations/{o}/`)

| Rota | Capacidade | Efeito |
|---|---|---|
| `POST port-checks` | `discovery.run` (grant; alvo: escopo ou ativo) | `Idempotency-Key`; `202` com recibo (`id`, `state: queued`); `422 target_out_of_scope`, `422 asset_without_address`, `422 range_denied`, `422 too_many_ports`, `429 port_check_limit_reached` |
| `GET port-checks`, `GET port-checks/{id}` | `discovery.read` | cursor; estado, resultados, `wait_reason` |
| `POST port-checks/{id}/cancel` | quem pediu ou `discovery_scope.manage` | `If-Match`; idempotente |

`401` → `404` → `403` → `400`; `404` também para recurso de outra organização.

### Matriz (T-04)

| Capacidade | Admin. global | Admin. org. | Operador | Leitor |
|---|---|---|---|---|
| `discovery.run` (verificar) | G | G | G | — |
| `discovery.read` (ver resultados) | A | A | A | — |

### Auditoria e eventos

`port_check.requested` (`check_id`, `mode`, `target_ip`, `port_count`, `grant_id`), `port_check.completed\|failed\|cancelled\|expired`. Chaves novas em `DETAIL_KEYS`: `check_id`, `target_ip`, `port_count`. Nunca bytes recebidos, banner ou conteúdo. Sem evento de outbox obrigatório.

### Invariantes de segurança

- **S4-1 (3 camadas)** Alvo fora de escopo/ativo sem grant recusado na **API** (`422`), no **banco** (gatilho em `port_checks`, também para o dono) e no **AGENT** (pedido forjado: `refused_scope`, **0 sockets**).
- **S4-2** O endereço da forma `asset` vem do inventário e do pacote, **nunca** do corpo; endereço diferente do `management_address` do pacote ⇒ recusa no AGENT.
- **S4-3** Lista de negação fixa e exclusões absolutas (127/8, 169.254/16 incl. 169.254.169.254, 224/4, 240/4, 0/8, 255.255.255.255).
- **S4-4** Só TCP `connect()`; sem UDP, ICMP, SYN, socket cru; ≤ 16 portas; sem varredura de faixa.
- **S4-5** Grant `discovery.run` de **todos** os papéis, recalculado sob trava no aceite; `authorized_until` respeitado.
- **S4-6** *Timeout* e limites: estouro é erro visível (`filtered`/`422`/`429`), nunca silêncio.
- **S4-7** Isolamento: organização B nunca vê nem alcança verificação da A.
- **S4-8** O resultado é dado limitado e de vocabulário fechado; nada do que o alvo envia é lido além do `connect`.

### Provas exigidas

`tests/port_checks.rs` (banco, `TARANTULA_TEST_REQUIRE_DB=1`) e `port_check_gate.rs` (AGENT; espião de sockets; laboratório interno).

1. **Escopo (roadmap):** IP fora de qualquer escopo habilitado, no `exclude`, escopo desabilitado/removido, 127.0.0.1, 169.254.169.254, multicast, IPv6 ⇒ recusados; IP dentro do escopo e do grant ⇒ aceito (controle positivo). **Pedido forjado no AGENT** (IP fora do escopo do pacote, `asset` com endereço diferente do pacote): `refused_scope` com **0 conexões** (espião).
2. **Grant:** sem grant (Administrador global e da organização incluídos), grant `site` de outro site, grant de `tag` na forma `scope` (não cobre), grant de ativo na forma `asset` (cobre); a matriz T-04 completa e IDOR com a organização B.
3. **Forma `asset`:** `management_ip` ausente/hostname ⇒ `422`; corpo com `ip` e `asset_id` ⇒ `400`; ativo de outra organização ⇒ `404`.
4. **Limites e tempo:** 16/17 portas; *timeout* de 2 s com tempo pausado ⇒ `filtered`; porta com RST ⇒ `closed`; porta aberta ⇒ `open`; semáforo de 64 compartilhado com a descoberta (uma descoberta cheia atrasa, não fura, a verificação); 7ª verificação no minuto ⇒ `429`.
5. **Estados:** transições proibidas por SQL direto e pelo dono; `expired` em 10 min sem AGENT.
6. **Persona de laboratório** (rede `--internal`): SSH 22, Telnet 23, porta fechada, porta que descarta.
7. **Mutações (6):** contenção em escopo na API; gatilho do banco; conferência do escopo/endereço no AGENT; lista de negação; exigência do grant na forma `asset`; limite de 16 portas.

### Dependências e riscos

Depende de T2 (escopo, pacote), T3 (`Scope`, `Permitted`, semáforo). Nenhuma dependência nova. Riscos: TCP não prova serviço (só alcance); porta 161 TCP é inútil para SNMP (documentado na tela); o AGENT é origem de tráfego (limites e escopo contêm).

### Migrações

SERVER `0420`, `0421` (correção); `0422–0429` livres. AGENT `0045–0046` **reservadas e vazias** (sem tabela local).
