> Parte do [CONTRATO-OND-05](../CONTRATO-OND-05.md) (índice, matriz de permissões, regras transversais e perguntas abertas). Um arquivo por tarefa: trilhas paralelas editam arquivos diferentes. **Rascunho (05-T1, revisto em 05-T1b). Revisão do Sênior obrigatória (parser de entrada de rede, escopo, protocolo).**

## Descoberta no AGENT (05-T3)

Fontes: [05-T0](05-T0-protocolo.md) (mensagens, *minor*, `unknown_kind`), [05-T2](05-T2-descoberta-server.md) (escopo, pacote, mensagens, evidência), ARQUITETURA ("Tarefas usam conexão TCP e consultas autenticadas onde adequadas; ICMP que exija privilégio adicional precisa de mecanismo mínimo revisado, sem executar todo o AGENT como administrador por conveniência"), roadmap 3.5 e 4.1 (rede interna `--internal`, sem SYN bruto, ICMP só por APIs sem privilégio), P-51 (provisório, Pergunta 2), DEC-014/025/030/036, 02-T13 (pacote, tempo), 03-T10 (cofre do AGENT), `collector/snmp/` (cliente SNMP v2c/v3 próprio, DEC-127), `status_probe.rs` (conexão TCP), `trusted_time.rs`, `storage_guard.rs`, `spool.rs`. Código novo: `Tarantula-AGENT/src/discovery.rs` (orquestração, limites, resultado), `discovery_scope.rs` (**o** portão de escopo), `discovery_icmp.rs` (Linux e Windows), `oui.rs` + `oui_table.bin` (gerado por `tools/gen_oui.py`, Python só como ferramenta, DEC-012), migrações do AGENT `0030_discovery_spool.sql` (`0031` é a correção), `tests/discovery_gate.rs`, `tests/discovery_probes.rs`, `tests/discovery_e2e.rs`. Edições cirúrgicas em `jobs.rs`/`session.rs`/`package.rs`/`config.rs` (Integrador).

### O que o AGENT faz e não faz

**Faz:** recebe uma `DiscoveryAssignment`, a **cruza com o escopo do pacote assinado**, sonda os endereços permitidos com limite de taxa e de concorrência, junta a evidência por IP e devolve lotes idempotentes. **Não faz:** não varre nada que não esteja no escopo do pacote; não usa socket cru, SYN, ARP ativo nem `pcap`; não autentica em SSH/Telnet (só lê banner); não tenta mais de uma vez cada credencial SNMP por host; não executa o AGENT com privilégio elevado; não guarda MAC/evidência entre execuções nem entre organizações; não decide registro de ativo.

### O portão de escopo (`discovery_scope.rs`)

`Scope::permit(ip) -> Result<Permitted, Denied>` é a **única** forma de obter um `Permitted` (construtor privado ao módulo); **toda** função que abre socket (ICMP, TCP, SNMP, cache de vizinhos) recebe `&Permitted`, nunca um `IpAddr` solto. `permit` exige, nesta ordem: (1) IP IPv4 fora da **lista de negação fixa** (`contracts::cidr::HARD_DENIED`: 0.0.0.0/8, 127.0.0.0/8, 169.254.0.0/16 incluindo 169.254.169.254, **100.100.100.200/32** (metadados de nuvem dentro de 100.64.0.0/10; L3), 224.0.0.0/4, 240.0.0.0/4, 255.255.255.255; a mesma implementação do SERVER, de T4 e de T8); (2) IP em algum `allow` do **escopo do pacote**; (3) IP em nenhum `exclude`; (4) execução não cancelada e janela aberta. A checagem roda **por IP, imediatamente antes de cada sonda** (defesa em profundidade contra erro de enumeração), além da verificação inicial do job inteiro.

### Ordem fixa ao receber `DiscoveryAssignment` (falha fechada; **nenhum socket é aberto antes do passo 5**)

1. **Pacote:** o da organização, ativo (`organization_state = active`), não vencido (DEC-026), contém o `scope_id` com `state = enabled` e **`revision` igual** à do pedido; `revision` do pacote **menor** que a pedida ⇒ não inicia (o SERVER só despacha após a confirmação do pacote; se acontecer, a ficha expira e é redespachada) ⇒ `refused_package`; `revision` do pacote **maior** que a pedida (o escopo mudou depois da autorização) ⇒ **`scope_changed`** (L6: a execução foi autorizada sobre a revisão antiga; o AGENT **não** a executa sobre a nova, o SERVER a fecha `failed(scope_changed)` e a pessoa a refaz). Só revisão **igual** executa.
2. **Alvos:** **cada** `target` do pedido ⊆ algum `allow` do escopo do pacote; um único fora ⇒ **o job inteiro** é recusado (`refused_scope`), nada é aparado em silêncio. Pedido de `tcp_ports`/`protocols` fora do escopo ⇒ idem. Os limites efetivos são `min(pedido, escopo do pacote, configuração do AGENT)`: `max_hosts` (≤ 4.096), taxa (≤ 50 hosts/s), concorrência (≤ 64) (P-51).
3. **Tamanho:** `effective_hosts` (alvos menos exclusões) ≤ `max_hosts` ⇒ senão `refused_limits`.
4. **Janela e tempo:** janela do escopo avaliada por **tempo comprovado** (DEC-036). Fora da janela comprovada ⇒ `refused_window` (fecha a execução `failed`, o SERVER a reagenda ou o usuário refaz); tempo **não comprovado** ⇒ **não inicia** e não envia `JobStart` (a ficha vence e o job volta à fila: adia sem renovar). Espaço: `storage_guard` em pausa ⇒ `refused_storage` (DEC-025: a descoberta é trabalho novo que precisa de espaço).
5. **`JobStart`** respondido `OK` (como em toda coleta); só então os sockets.

### Sondas (por IP permitido; cada uma passa por `Permitted`)

1. **Vivacidade:** ICMP *echo* (1 tentativa, 1 s) se o escopo tem `icmp` **e** o mecanismo existe; e conexão TCP às portas do escopo (≤ 16; ≤ 4 por host em paralelo; 2 s cada; sem `SYN` bruto: é `connect()` normal). Resposta ICMP, porta **aberta** ou **recusada (RST)** = vivo. Silêncio total = não vivo (host que descarta tudo é invisível; limite declarado).
2. **Banner (sem autenticar):** porta 22 aberta e `ssh_banner`: ler a linha de identificação (até `\n`, ≤ 255 bytes, 2 s) e fechar, **sem** trocar chaves nem autenticar. Porta 23 aberta e `telnet_banner`: ler ≤ 512 bytes em 2 s, **removendo** (sem responder) as negociações IAC. Qualquer outro byte é descartado; controle removido.
3. **SNMP:** só para host **comprovadamente vivo** (limita a exposição de *community* em claro) e se o escopo tem `snmp`; para cada credencial do escopo (≤ 3, na ordem; **finalidade `discovery`**, nunca um perfil de coleta: M7, T2), **uma** requisição GET com `sysObjectID.0`, `sysDescr.0`, `sysName.0`, `entPhysicalSerialNum.1` e `lldpLocChassisId.0` (1 tentativa, 2 s); para no primeiro sucesso; falha não é repetida. v2c só se o pacote traz `allow_snmp_v2c = true`; v3 usa o cliente próprio e o *engine ID* é descoberto na sessão. Segredos vêm do cofre (`Zeroizing`), nunca vão a quadro, log ou erro.
4. **MAC (evidência, não identidade):** para host vivo, ler **uma vez** o cache de vizinhos do SO (Linux: `/proc/net/arp`; Windows: tabela de vizinhos via `GetIpNetTable2`), **só para os IPs desta execução**, sem guardar a tabela e sem reaproveitar entre execuções ou organizações; `oui_vendor` pela tabela embutida (`oui_version` e data no resultado). O MAC só existe se o SO já o conhece (mesmo L2); **não** é verificado (roteador com *proxy ARP*) e o SERVER nunca o usa para identificar.

**ICMP sem privilégio (Pergunta 5):** Linux: *socket* de datagrama ICMP (`SOCK_DGRAM`, `IPPROTO_ICMP`; funciona se o `gid` do processo está em `net.ipv4.ping_group_range`); Windows: `IcmpSendEcho` (`IcmpCreateFile`, chamada bloqueante em `spawn_blocking`). Sem permissão/API: **não** se tenta privilégio nem socket cru; a vivacidade cai para TCP e o resumo registra `icmp_unavailable` (visível). Nenhum binário auxiliar com privilégio; o AGENT não roda elevado.

### Limites, taxa e cancelamento

- **Concorrência:** um semáforo de 64 permissões **por AGENT** (todas as organizações juntas); cada tentativa de sonda (ICMP, `connect`, SNMP) ocupa uma. **Taxa:** *token bucket* de 50 inícios de host por segundo (por execução; **uma** execução por AGENT por vez). Os dois são `min(escopo, AGENT)`.
- **Prazo:** 30 min por execução (provisório); estourou ⇒ `partial(deadline)` com o que há. Janela fechando durante a execução (checada a cada 1 s com tempo comprovado) ⇒ `partial(window_closed)`.
- **Cancelamento:** o AGENT envia `JobProgress` a cada ≤ 2 s; `CANCEL_REQUESTED` (ou `STALE`/`EXPIRED`) faz `Scope::permit` passar a negar (**nenhum novo IP é sondado**), sondas em voo terminam ou são abortadas em ≤ 3 s, o lote pendente é enviado e o job fecha `CANCELLED`. Perder o fluxo gRPC **não** para a execução em curso até o prazo; ela segue e guarda o resultado no *spool* (DEC-014), e o SERVER, sem lease, a fecha `failed(agent_lost)` mas **aceita** o resultado tardio do mesmo AGENT com a mesma ficha (03-T13).

### Resultado (idempotente, durável)

Lotes de ≤ 200 hosts e ≤ 128 KiB, `payload = TARANTULA_AGENT_DISCOVERY_V1\n` + JSON (vocabulário fechado do T2), enviados em `AgentFrame.discovery_result {organization_id, job_id, fencing_token, seq, payload}`. Cada lote é gravado no **SQLite da organização** (`discovery_result_spool`) **antes** de enviar e só é apagado depois do `OK` do SERVER (DEC-025: resultado não aceito não se descarta; execução **nova** é que pausa quando falta espaço). Reenvio após queda usa o mesmo `seq` (o SERVER é idempotente). Campo acima do teto é cortado **com marcação** (`…` e `truncated`) **no AGENT** apenas em banner (255/512); o SERVER recusa o que ainda exceder (T2). A saída só vai ao canal da **própria organização**; nenhum cache comum às organizações.

### O que o AGENT registra

No `log` estruturado (vocabulário fechado de `agent_log`, que ganha `discovery.started`, `discovery.finished`, `discovery.refused`: fragmento ao dono do vocabulário): id da execução, id do escopo, contagens, código. **Nunca** IP sondado individual, banner, MAC, credencial.

### Dados do AGENT (migração `0030`)

`discovery_result_spool (organization_id, run_id, seq, payload blob, created_at, acked_at, PRIMARY KEY(organization_id, run_id, seq))`. Purga dos reconhecidos **depois** do `OK`, item a item. Nenhuma tabela de evidência/MAC além do lote em voo.

### Invariantes de segurança

- **A3-1 (S2-2)** Nenhum socket antes de `Scope::permit` do job **e** de cada IP; um alvo fora do escopo recusa o **job inteiro**, com 0 sockets abertos (espião de sockets).
- **A3-2** O escopo vem do **pacote assinado**, nunca do pedido; revisão igual; pacote vazio/vencido/de organização suspensa ⇒ recusa (exceção declarada a DEC-071, Pergunta 11).
- **A3-3** Lista de negação fixa e exclusões são absolutas: nunca sondadas, nem por escopo "permissivo".
- **A3-4** Sem SYN, ARP ativo, socket cru ou `pcap`; ICMP só por API sem privilégio; o AGENT não roda elevado.
- **A3-5** Taxa ≤ 50 inícios de host/s e ≤ 64 sondas simultâneas por AGENT (medidos com relógio e contador injetados).
- **A3-6** Cancelar interrompe **novos** IPs em ≤ 1 s e fecha em ≤ 3 s; resultado já obtido é entregue.
- **A3-7** SNMP: só em host vivo; uma tentativa por credencial; v2c só com a marca; credencial nunca sai do AGENT.
- **A3-8** Banners e respostas são entrada **não confiável**: tamanho limitado na leitura (não depois), controle removido, IAC descartado, sem alocação proporcional ao que o remoto envia.
- **A3-9 (DEC-030)** MAC e evidência não cruzam execuções nem organizações; mesma faixa em duas organizações do mesmo AGENT não vaza nada de uma para a outra.
- **A3-10 (DEC-025)** Resultado não confirmado é preservado e reenviado idempotentemente; falta de espaço pausa **novas** execuções.
- **A3-11 (DEC-036)** Janela por tempo comprovado; não comprovado não inicia e não renova.

### Provas exigidas (E2/E3; **somente** a rede interna do laboratório, roadmap 4.1/L6)

1. **Escopo (`discovery_gate.rs`):** pedido com um alvo fora do `allow` ⇒ job recusado **sem nenhum socket** (espião) e com controle positivo (pedido dentro abre); exclusão nunca sondada; 127.0.0.1, 169.254.169.254, **100.100.100.200**, multicast e 255.255.255.255 nunca sondados mesmo com escopo que os inclua (escopo montado em memória; um IP vizinho de 100.64.0.0/10 **é** sondável: controle da lista exata); `revision` **menor** ⇒ `refused_package`, **maior** ⇒ `scope_changed` (0 sockets nos dois), **igual** ⇒ executa (L6); pacote vencido, vazio e de organização suspensa; portas/protocolos fora do escopo; `effective_hosts` acima do teto.
2. **Taxa e concorrência (`discovery_probes.rs`):** tempo pausado do `tokio`: nunca mais de 50 inícios por segundo nem de 64 sondas simultâneas; escopo mais restrito prevalece sobre o AGENT e vice-versa.
3. **Cancelamento e janela:** novo IP não é sondado após `CANCEL_REQUESTED`; lote parcial entregue; janela que fecha no meio ⇒ `partial`; tempo não comprovado ⇒ não inicia (sem `JobStart`).
4. **Sondas contra personas do laboratório:** host vivo por ICMP, só por TCP, só por RST, descartando tudo; banner SSH/Telnet; SNMP v3 e v2c (esta só com a marca); MAC apenas de IP desta execução; ICMP indisponível ⇒ `icmp_unavailable` e TCP segue.
5. **Durabilidade:** matar o AGENT no meio: ao voltar, lotes não confirmados são reenviados com o mesmo `seq` e o SERVER não duplica; disco cheio pausa nova execução sem perder o pendente.
6. **Isolamento:** AGENT compartilhado com a mesma faixa em duas organizações: resultados e MAC separados; nenhum campo de A aparece nos quadros de B.
7. **Entrada hostil:** banner de 1 MiB sem `\n`, binário, inundação de IAC, resposta SNMP malformada/enorme: memória limitada e erro tipado, sem *panic* (`unwrap` proibido em produção).
8. **Segredo e privilégio:** varredura de quadros, log, SQLite e arquivos: nenhuma *community*/chave; varredura do código-fonte: nenhum `SOCK_RAW`/`IPPROTO_RAW`/`pcap`/`CAP_NET_RAW`.
9. **Mutações (8):** contenção no escopo do job; exclusão; lista de negação; portão por IP removido (sonda direta com `IpAddr`); limitador de taxa; semáforo; SNMP em host não vivo; isolamento do cache de MAC entre organizações.

### Dependências e riscos

Dependências **ainda pendentes** (índice, Pergunta 5/12; DEC-131 **não** as aprovou): `socket2` direto (já no lockfile) e *features* `Win32_NetworkManagement_IpHelper` do `windows-sys` (já usado) dependem do **relatório P-01**; tabela OUI embutida (licença a confirmar). Depende também de **T0** (mensagens e *minor*). Riscos: `ping_group_range` varia por distribuição (sem permissão, vivacidade só por TCP); hosts que descartam ICMP e todas as portas declaradas são invisíveis; o AGENT é um ponto de varredura (por isso escopo + limites + janela); cache de vizinhos do SO difere por plataforma (prova só no laboratório Linux/WSL e no Windows de desenvolvimento, **não** na matriz inteira: E3, não E4); dimensionamento não medido (DEC-015).

### Migrações

AGENT `0030` (implementação), `0031` (correção); `0032–0034` livres. SERVER: bloco `0410` reservado e **vazio**.
