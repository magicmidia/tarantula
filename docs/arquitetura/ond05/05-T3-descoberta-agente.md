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
- **Cancelamento:** o AGENT envia `JobProgress` a cada ≤ 2 s; `CANCEL_REQUESTED` (ou `STALE`/`EXPIRED`) faz `Scope::permit` passar a negar (**nenhum novo IP é sondado**), sondas em voo terminam ou são abortadas em ≤ 3 s, o lote pendente é enviado e o job fecha `CANCELLED`. Perder o fluxo gRPC **não** para a execução em curso até o prazo; ela segue e guarda o resultado no *spool* (DEC-014). **O SERVER NÃO aceita resultado tardio** (correção B2, 11/11/2026): sem lease corrente (`stale`/`expired`) ele fecha a execução `failed(agent_lost)` e não recebe mais lote algum dela, por mais tarde que chegue. Por isso os lotes saem **durante** a execução (a cada sessão, logo depois da renovação do lease) e não só depois dela; o *spool* só é apagado depois do recibo do SERVER ou de uma recusa definitiva, e o que ainda não saiu quando o lease se perde é perdido **com contagem** (log `job_stopped`, chave `pending`), nunca em silêncio.

### Resultado (idempotente, durável)

Lotes de ≤ 200 hosts e ≤ 128 KiB, `payload = TARANTULA_AGENT_DISCOVERY_V1\n` + JSON (vocabulário fechado do T2), enviados em `AgentFrame.discovery_result {organization_id, job_id, fencing_token, seq, payload}`. Cada lote é gravado no **SQLite da organização** (`discovery_result_spool`) **antes** de enviar e só é apagado depois do `OK` do SERVER (DEC-025: resultado não aceito não se descarta; execução **nova** é que pausa quando falta espaço). Reenvio após queda usa o mesmo `seq` (o SERVER é idempotente). Todo campo de texto é cortado **com marcação** (`…`) **no AGENT**, com os **mesmos tetos** do SERVER (`contracts::discovery_batch`: banner 255/512, `sysDescr` 512, `sysName` 128, serial e chassis 64): o corte e a remoção de caracteres inseguros são `discovery_batch::clean_text`/`unsafe_char`, o mesmo código que o SERVER usa para validar (correção B1); um `sysObjectID` que não é OID válido (≤ 128 bytes) é **descartado**. O SERVER continua recusando o que exceder (T2), mas o AGENT já não o produz. Um lote que o SERVER recusa mesmo assim (`Rejected`) é baixado do *spool* para a execução fechar, **contado** (`discovery_jobs.rejected_batches`, migração `0031`), logado (`discovery_batch_rejected`) e levado no resumo (`rejected_batches`): a execução fecha `partial` (`agent_limit`), **nunca** `completed` limpo. A saída só vai ao canal da **própria organização**; nenhum cache comum às organizações.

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


## Implementação, provado, não provado, dívidas (05-T3, 11/11/2026)

Trilha `dag`, slot de build `e3`. Migração do AGENT **0030** (`0031` fica para a correção da revisão); SERVER **0410** (gancho da credencial de escopo; `0411` fica para a correção da revisão da T3). A T4 usa **0412** (`0413` correção).

### O que entrou, por arquivo

- AGENT `src/discovery_scope.rs`: **o** portão. `Scope::permit(IpAddr) -> Result<Permitted, Denied>` (IPv4; lista de negação `contracts::cidr::HARD_DENIED`; `allow` do escopo do pacote; `exclude`; execução parada), único construtor de `Permitted`; `admit` cruza o pedido com a entrada do pacote (alvo fora de um `allow`, protocolo ou porta fora do escopo, mais hosts que `min(pedido, escopo, 4.096)` recusam o **job inteiro**; revisão menor `scope_not_in_package`, maior `scope_changed`; escopo ausente/removido `scope_not_in_package`, desabilitado `scope_disabled`); `window_state` (janela só **aberta** se o intervalo provado inteiro cabe nela). `ScopePolicy::production()` é a única da produção; `lab_loopback()` (feature `diagnostics`) libera 127/8 só para teste.
- AGENT `src/discovery.rs`: o motor. Trait `Net` (todo método recebe `&Permitted`), `SystemNet` (connect TCP, banner com buffer fixo, SNMP v2c/v3 pelo cliente próprio, MAC do cache do SO), `run` (taxa por intervalo, semáforo de 64 por AGENT mais o da execução, cancelamento, prazo, janela, lotes por contagem e por bytes), `Addresses` (alvos fundidos, exclusões saltadas por intervalo), limpeza de banner e de IAC.
- AGENT `src/discovery_icmp.rs`: ICMP por *socket* de ping sem privilégio (Linux, `libc` já dependência) e cache de vizinhos (`/proc/net/arp`).
- AGENT `src/jobs/discovery.rs` + edições em `jobs.rs`: `take_discovery` (ordem: um por AGENT, autorização por tempo comprovado, disco, pacote/escopo, janela, credenciais, `JobStart`, só então sockets), tabelas locais, `recover`/`renew`/`flush` na sessão, reenvio de lote com o mesmo `seq` até o recibo. Migração `0030_discovery.sql`: `discovery_jobs` e `discovery_result_spool` (lote **selado** com a chave da organização; gatilhos: nada não confirmado é apagado, lote nunca muda).
- Outras edições mínimas: `spool.rs` (`encrypt_with_aad`/`decrypt_with_aad` `pub(crate)`; no teste de capacidade o teto de páginas foi de 64 para 128 porque o esquema cresceu), `trusted_time.rs` (`latest_unix_seconds`), `agent_log.rs` (códigos `discovery_started|finished|refused`, chaves `scope`, `probed`, `alive`), `jobs/kind_tests.rs` (`discovery.run` deixou de ser `kind_not_implemented`).
- SERVER `migrations/0410_discovery_credential_delivery.sql`: `issue_credential_delivery` ganha a segunda forma de "ligado": perfil listado pela **última** revisão de um escopo **habilitado** deste AGENT (`CREATE OR REPLACE`; ninguém a substituíra desde a 0130, conferido em `migrations/` e `src/`). Manifesto atualizado.

### Decisões e afastamentos do rascunho

1. **Cancelamento e `JobProgress` na cadência da sessão.** O executor roda numa tarefa própria e só a sessão fala com o SERVER; renovação e cancelamento chegam **uma vez por sessão** (`sync_interval`), como em toda coleta. Dado o sinal: nenhum IP novo, nenhuma tentativa pendente (o portão responde de novo depois da espera pela permissão) e fecho em até 3 s. O `JobProgress` a cada 2 s do rascunho **não existe**.
2. **Tabela própria** (`discovery_jobs`) em vez de estender `agent_jobs` (o `CHECK` de `kind` obrigaria reconstruir a tabela das coletas e colidiria com as outras trilhas).
3. **Banner cortado leva `…` no próprio texto**; o JSON do lote (`deny_unknown_fields`) não tem campo `truncated`.
4. **`oui_vendor`/`oui_version` ausentes** (licença/origem da tabela OUI sem decisão: Pergunta 12). Nenhum `oui.rs` nem `gen_oui.py`.
5. **Windows sem ICMP e sem cache de vizinhos** até decidir a *feature* `Win32_NetworkManagement_IpHelper` do `windows-sys` (P-01, Pergunta 5): o AGENT no Windows sonda só por TCP, o resumo diz `icmp_unavailable` e não há MAC. **Pergunta ao Gerente.** `socket2` **não** foi preciso (Linux usa `libc`).
6. **Timeout TCP de 3 s no Windows** (2 s no resto): medido em 11/11/2026, um `connect` a porta fechada em loopback só devolve a recusa depois de cerca de 2,04 s; com 2 s o fechado viraria `filtered`.
7. **SNMP v3:** o perfil não traz protocolo de autenticação; o AGENT usa `authPriv`/SHA-256 (`authNoPriv` e `noAuthNoPriv` só com opt-in, que a descoberta não liga). Equipamento só com SHA-1 não é lido até existir o campo.
8. **Códigos de fechamento** (lista fechada do SERVER): recusa de escopo/alvo/porta/protocolo/limite = `agent_out_of_scope`; sem pacote, escopo ou com revisão menor = `scope_not_in_package`; credencial listada e indisponível = `credential_unavailable`; fora da janela = `window_closed`; `authorization_expired` não está na lista e o SERVER o lê como `agent_failed`. Tempo não comprovado e disco em pausa **não fecham**: não há `JobStart` e a ficha vence (o SERVER redespacha).
9. Exclusões grandes não custam: `Addresses` salta o intervalo excluído.

### Provado (só loopback; nenhuma rede real)

Unidade em `discovery_scope.rs`, `discovery.rs`, `discovery_icmp.rs`; `tests/discovery_gate.rs`, `tests/discovery_probes.rs` e `src/jobs/discovery_tests.rs` (servidor gRPC real em loopback, pacote assinado e instalado, listeners de controle). Cobrem: alvo fora do escopo recusa o job inteiro com **zero** conexões e o controle dentro conecta; pacote forjado com 127/8, 169.254/16, 100.100.100.0/24, 8.8.8.0/24 recusado; 100.100.100.200 negado e 100.100.100.201 sondável; exclusão nunca sondada (também com listener de controle em 127.0.0.2); revisão menor/maior/igual; organização suspensa (pacote vazio) e sem pacote; tempo não comprovado não inicia; janela por tempo comprovado; taxa (relógio virtual) e concorrência (escopo, AGENT e semáforo compartilhado); cancelamento, prazo, janela e disco cheio dão resultado **parcial** com o motivo; ICMP indisponível cai para TCP e o resumo diz; SNMP só em host vivo, uma tentativa por credencial, v2c só com a marca (o agente SNMP simulado recebe **zero** datagramas sem ela), v3 SHA-256; MAC só de host vivo e sem memória entre execuções; lotes dentro dos tetos e aceitos pelo `parse_batch` do SERVER; banner de 1 MiB sem fim de linha, inundação de IAC, ruído binário e servidor mudo; reenvio do lote com o mesmo `seq` até o OK; execução morta fechada `uncertain` depois de entregar os lotes; ficha que não é mais nossa para a execução e liquida o *spool*; cancelamento no renovo; duas organizações sem cruzar *spool*; credencial listada e não entregue recusa em vez de pular o SNMP; nem o log nem o arquivo local guardam o endereço em claro. SERVER: `tests/discovery_credential_delivery.rs` (3, banco real).

### Execução (11/11/2026, CARGO_TARGET_DIR=C:/tarantula-target-e3)

`python -X utf8 tools/verificar.py run --afetados`: **VERDE COM RESSALVAS, passou 1148, falhou 0, ignorado 1** (fmt e clippy -D warnings ok; server/lib 274, server/compartilhado(7) 41, agent/lib 232, agent/compartilhado(51) 483, contracts 89+20, runtime_guard 5). Puladas (9) e impedidas (4) são as de laboratório/volume pequeno de sempre (SNMP real, personas SSH/REST/Telnet, jobs_e2e sem simulador, volume pequeno); nenhuma é do que este passo alterou. **Não executado:** laboratório de personas, `cargo test --workspace` fora do `--afetados`, Linux (ping/ARP).

### Mutações (8; quebrar, ver falhar, restaurar, conferir por hash; 11/11/2026)

Todas **mortas**, cada arquivo restaurado (o script compara o SHA-256 antes e depois): M1 contenção do alvo no escopo; M2 exclusão; M3 lista de negação no `permit`; M4 o portão não é perguntado de novo depois da espera pela permissão; M5 limitador de taxa 4x mais frouxo; M6 semáforo do AGENT removido; M7 SNMP/MAC também em host que não respondeu; M8 `scope_changed` deixa de recusar. Sobreviventes: nenhum. O gancho SQL da 0410 não entrou nas 8 (o teste de banco tem o controle e as recusas).

### Não provado / dívidas

- **Linux:** o *socket* de ping e a leitura de `/proc/net/arp` **não foram executados** (só a análise do texto e a soma de verificação do pedido); sem `ping_group_range` o AGENT cai para TCP e diz. **Windows:** ver decisão 5.
- `discovery_e2e.rs` (SERVER real + AGENT real com mTLS) **não foi escrito**: o AGENT foi provado contra um servidor gRPC de roteiro e o SERVER contra o AGENT simulado (T2); o encontro dos dois fica para o laboratório (T11).
- Sem laboratório de personas: sondas contra SSH/Telnet/SNMP reais, `ping` real e dois AGENTs compartilhados em rede interna **não** foram feitas.
- Dimensionamento (4.096 hosts a 50/s, 64 sondas) é o provisório de P-51, **não medido**.
- O SERVER ainda só entrega o pacote na abertura da sessão (dívida do T2); `warm_credentials` não pré-aquece credenciais de escopo (a busca é na partida da execução).
- Revisão do Sênior: **pendente** (obrigatória).

### Revisão do Sênior (migração SERVER 0411; AGENT 0031)

Correções aplicadas em 11/11/2026 (trilha `dg2`, slot `e3b`), cada uma com teste de controle positivo. Itens B1 a B9 do parecer; B3, B4 e B5 estão em [05-T4](05-T4-verificador-portas.md).

- **B1 (média-alta) lote inteiro recusado por um campo SNMP.** O AGENT não cortava os campos SNMP (`value_text` vai até 256) e o SERVER recusa o lote de 200 hosts por um `sysName` de 150. Agora `facts_of` corta cada texto no teto do SERVER com marca, remove o inseguro e descarta OID inválido; `clean_text`/`is_oid`/`unsafe_char` vivem no contrato (uma só implementação). Lote recusado mesmo assim nunca some sem sinal: contado, logado e levado no resumo; a execução fecha `partial`. SERVER: `Summary.rejected_batches` (campo aditivo), `discovery_record_summary` com o parâmetro novo (0411), contagem em `discovery_runs.summary`. Testes: `hostile_snmp_values_are_cut_to_the_ceilings_of_the_server_so_it_accepts_the_batch` (sysName de 150, chassis binário de 30 bytes, serial de 100, OID de 40 arcos, lidos por `parse_batch`), `a_batch_the_server_refuses_is_counted_logged_and_the_run_closes_partial_never_clean`, e no SERVER o caso `rejected_batches` em `the_run_follows_its_job_to_every_end...`.
- **B2 (decisão: sem aceite tardio).** Ver "Limites, taxa e cancelamento" acima. `renew_discovery` envia o *spool* logo depois do `JobProgress` (`send_batches`, compartilhado com `flush_discovery`); lease perdido conta o que ficou. Teste: `the_batches_go_while_the_run_is_still_running_and_a_lease_lost_then_counts_what_was_unsent`.
- **B6 credencial v2c.** A espécie da credencial (v2c ou v3) está **dentro** da entrada selada do cofre, então só se sabe depois de abri-la: não dá para filtrar *antes* de buscar. O filtro vale no primeiro instante em que a espécie é conhecida: com `allow_snmp_v2c = false` a credencial v2c é descartada (`Zeroizing`) ali, nunca chega ao plano, e quando não sobra nenhuma a execução é recusada `credential_unavailable` (em vez de varrer sem o SNMP que pediu). Teste: `a_scope_whose_only_credential_is_v2c_without_the_mark_refuses_the_run_and_with_the_mark_it_runs`. **Afastamento declarado:** a busca no cofre (e a cópia entregue pelo SERVER) continua acontecendo; só o uso é barrado.
- **B7.** `discovery_icmp::echo` e `neighbor_mac` recebem `&Permitted`: um `IpAddr` solto não alcança mais o socket de ICMP nem a tabela de vizinhos.
- **B8.** `kind_refusal` lê o `min_minor` de cada tipo (`KindClass::Ond05 { min_minor }`); a constante `NEIGHBORS_MIN_MINOR` do AGENT saiu. Teste sobre a classe (`each_kind_of_protocol_1_5_needs_the_minor_of_its_own_group`), porque os grupos ainda compartilham o minor 5.
- **B9 janela.** `window_state` só dá `Open`/`Closed` quando o intervalo provado inteiro está no **mesmo dia UTC** e é **mais estreito que a janela**; senão `Unproven` (adia, sem renovar). Antes, dois extremos dentro de janelas de dias diferentes davam `Open`, e dois extremos fora com a janela no meio davam `Closed`. Teste: `an_interval_wider_than_the_window_or_across_midnight_proves_nothing`.
- **0411 `scope_linked`.** `issue_credential_delivery` exige também `p.purpose = 'discovery'` (a entrega não confia só no gatilho do escopo). Teste: `a_profile_that_is_no_longer_of_the_purpose_discovery_is_not_delivered_even_if_a_scope_lists_it`.
- **Windows (feature `Win32_NetworkManagement_IpHelper` do `windows-sys =0.61.2`, aprovada pelo Gerente; sem crate nova, sem outra feature).** ICMP por `IcmpSendEcho` (sem privilégio; só `Status = IP_SUCCESS` **do próprio endereço** conta como vivo; chamada bloqueante em `spawn_blocking`) e cache de vizinhos por `GetIpNetTable` (só entradas `DYNAMIC` de 6 bytes não nulos; `GetIpNetTable2` exigiria as features `Ndis` e `WinSock`, que não foram pedidas). Sem SYN bruto nem ARP ativo. Prova: `windows_echoes_loopback_without_privilege_and_reads_a_table_without_panicking` (executado no Windows de desenvolvimento) e `only_a_learned_six_byte_non_zero_entry_of_the_asked_address_is_a_windows_mac`. A decisão 5 de "Implementação" (Windows sem ICMP e sem MAC) fica **superada**.

**Registrado (decisões do Gerente, sem mudança de código):**

- **SNMP v3 só SHA-256 (provisório).** O perfil não traz o protocolo; equipamento só com SHA-1 não é lido. **Pendência de produto:** campos `auth_protocol`/`priv_protocol` no perfil SNMP de finalidade `discovery`.
- **MAC do cache do SO é evidência NÃO verificada.** O AGENT não envia ARP; lê o que o SO já tem (proxy ARP de roteador responde por outros). O SERVER o guarda como `os_neighbor_cache` e nunca o usa para identificar.
- **Uma execução por AGENT, para todas as organizações** (P-51, provisório), não uma por organização.
- **Cancelamento na cadência da sessão** (`sync_interval`), não a cada 2 s.

**Não provado:** a **rodada Linux** (ICMP por *socket* de ping com `net.ipv4.ping_group_range`, leitura de `/proc/net/arp`, `clippy` no alvo Linux) **não foi executada** nesta trilha e é **exigida antes do aceite**. As provas desta correção rodaram no Windows.
