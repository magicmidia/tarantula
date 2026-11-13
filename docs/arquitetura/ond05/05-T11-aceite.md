> Parte do [CONTRATO-OND-05](../CONTRATO-OND-05.md) (índice, matriz de permissões, regras transversais e perguntas abertas). Um arquivo por tarefa: trilhas paralelas editam arquivos diferentes. **Rascunho (05-T1, revisto em 05-T1b). O terminal da v1 é SOMENTE LEITURA (decisão do Gerente, provisória): os cenários de escrita (D5-W) ficam fora do aceite da OND-05 e só entram com o T7-W/T8-W/T9-W. T11 começa já em T2 (laboratório) e fecha depois de tudo.**

## Aceite da OND-05 (05-T11, Júnior; o Pleno revisa os testes)

Fontes: ARQUITETURA ("Aceite do bloco: ... terminal sem acesso ao hospedeiro, descoberta fora do escopo bloqueada, topologia com proveniência, nenhuma permissão transferida entre organizações"), roadmap 4 (laboratório: somente loopback e rede Podman `--internal`, `tarantula-lab-*`, segredos sintéticos em `.local/`, L3/L4 personas, L6 rede interna com centenas de personas leves e frota de AGENTs) e 5.1 (onda 05: testes `discovery`, `topology`, `terminal` com revogação e ticket; evidência `ond05-verificacao.md`), DEC-113 (laboratório não certifica equipamento), DEC-126 #3 (simuladores: `sshd` com personas por script, Telnet e REST em Python *stdlib*, SNMP com Net-SNMP, **nenhum** pacote Python de terceiros), [LAB-SIMULADORES](../../desenvolvimento/LAB-SIMULADORES.md), [QUALIDADE](../../desenvolvimento/QUALIDADE.md), [LICOES-REVISAO](../../desenvolvimento/LICOES-REVISAO.md) 14–16. Arquivos: `tools/lab-sim/scenarios/accept_ond05.py` (caminho do roadmap; **o laboratório hoje está em `docs/desenvolvimento/lab-sim/`**: o Integrador confere onde a T15 da OND-04 o pôs e segue o mesmo lugar) e `docs/desenvolvimento/ond05-verificacao.md`. Nenhum dos dois altera contrato nem código de produto. A verificação é o script (`python -X utf8 tools/verificar.py run --suites …`), não o Júnior.

### Limites do aceite (declarar no relatório)

Tudo é **E2/E3**: automatizado e contra simuladores do laboratório. **Não** é E4 (matriz DEC-040) nem E5. Nada aqui declara compatibilidade com equipamento, valida firmware real, nem prova capacidade (DEC-015): as medições são **registradas com a máquina e a data**, sem limiar prometido. Nenhum teste toca rede ou equipamento real; a descoberta e o terminal só alcançam a rede `--internal` do laboratório.

### Extensões do laboratório necessárias (item do Júnior, antes de T3/T8 poderem ser provados em E3)

1. **L6 reduzido:** rede `--internal` com personas leves de comportamento controlado (vivo e responde ICMP, só TCP, só RST, descarta tudo, banner SSH, banner Telnet, SNMP v3, SNMP v2c) em **duas** faixas sobrepostas para duas organizações (mesma faixa, redes distintas), centenas de endereços, sem saída. Meta só de laboratório: o número de personas é o necessário para 4.097/4.096 hosts dos limites (comprovar o limite pelo SERVER/AGENT com alvos sintéticos, não com 4.096 contêineres: o espião de sockets do AGENT e o tempo pausado cobrem taxa e teto).
2. **SNMP com LLDP-MIB:** persona Net-SNMP que publica `lldpRemTable`/`lldpLocPortTable` para pares de personas (ativo A vê B e B vê A; A vê C sem que C veja A; B muda de porta; dois relatórios que conflitam).
3. **SSH interativo:** `sshd` com persona que oferece *prompt*, eco, modo `enable` fictício, paginação e comandos de saída grande (para o limite de saída), registrando **o que o servidor viu** (`pty-req`, `shell`, e qualquer outro pedido de canal) e os bytes de entrada recebidos.
4. **Telnet interativo** (Python *stdlib*, RFC 854/855): negocia ECHO/SGA/TTYPE/NAWS, oferece `NEW-ENVIRON` (para provar a recusa), registra os bytes recebidos e se `0xFF` do usuário chegou escapado.
5. **Persona hostil de saída:** emite OSC 52, OSC 8, títulos, DA/DSR/`CSI 21 t`/DECRQSS/XTGETTCAP, inundação de CSI/OSC e linha de 1 MiB, e **registra qualquer byte que o cliente lhe devolva** (para provar que nenhuma resposta volta).
6. **Frota mínima de AGENTs** (`tools/loadgen` ou equivalente) para o cenário de dois AGENTs/duas organizações; um **AGENT compartilhado** com as duas organizações.
7. **Relógio injetável** nos dois lados onde o cenário exige (revogação ≤ 10 s, `time_unproven`, janela).

### Cenários (um por linha; cada recusa tem **controle positivo** no mesmo cenário; "negativo" quer dizer que o teste precisa **falhar** se a proteção for removida)

**F. Protocolo (05-T0; roda antes de A–E)**

| # | Cenário | Passa quando |
|---|---|---|
| F1 | despacho por *minor* | AGENT com *minor* abaixo: `discovery.run`/`port.check`/`neighbors.collect` **não** são entregues e ficam `queued` com `agent_outdated`; no *minor* suficiente são entregues (controle); mutação do filtro falha |
| F2 | `unknown_kind` | `kind` desconhecido ⇒ job fechado `unknown_kind` com 0 coletas e 0 sockets; `kind` vazio ⇒ coleta de configuração; `facts.collect` ⇒ fatos (controles); mutação que restaura o *fallback* falha |
| F3 | terminal por *minor* | AGENT sem o *minor* de terminal ⇒ `409 terminal_agent_outdated`, 0 tickets, 0 quadros enviados; a tela mostra "AGENT desatualizado" |
| F4 | compatibilidade e numeração | mensagem nova decodifica num decodificador sem os campos; nenhum número de campo reutilizado |

**A. Descoberta**

| # | Cenário | Passa quando |
|---|---|---|
| A1 | alvo fora do escopo | API `422`; `INSERT` direto recusado; pedido **forjado** ao AGENT recusa o job inteiro com **0 sockets** (espião); alvo dentro do escopo e do grant funciona |
| A2 | exclusão e lista de negação | IP excluído, 127.0.0.1, 169.254.169.254, **100.100.100.200** (L3), multicast nunca sondados, mesmo com escopo que os inclua; um IP vizinho de 100.64.0.0/10 é sondável (controle da lista exata) |
| A3 | grant | sem grant (Administrador global e da organização incluídos) recusa; grant `site` de outro site não cobre; grant vencido não inicia |
| A4 | duas organizações, faixa sobreposta, AGENT compartilhado | candidatos separados; nenhum campo (inclusive MAC) cruza; relatório da outra organização recusado. **Dois sites da mesma organização com a mesma faixa (M5):** candidatos separados e correspondência por IP só com ativo do mesmo site |
| A5 | candidatos e ambiguidade | (a regra forte por `chassis_id` é provada com **fixture** e declarada inerte em produção até 05-D1, L10) `known` por serial; `ambiguous` (dois ativos; só IP); registro `create`/`link` idempotente sob corrida; `create` em `known` recusado |
| A6 | taxa, concorrência, teto | ≤ 50 inícios/s e ≤ 64 simultâneas (tempo pausado, contador); `effective_hosts` 4.096 aceito e 4.097 recusado; nada perdido nas recusas |
| A7 | cancelamento e janela | novo IP não é sondado após cancelar (≤ 1 s); lote parcial chega; janela fechando ⇒ `partial`; tempo não comprovado não inicia; revisão do escopo no pacote **maior** que a pedida ⇒ `scope_changed` com 0 sockets (L6) |
| A8 | queda e durabilidade | AGENT morto no meio: lotes não confirmados reenviados com o mesmo `seq`, sem duplicar; disco cheio pausa **nova** execução sem perder o pendente |
| A9 | ICMP sem privilégio | sem permissão: `icmp_unavailable` e a vivacidade segue por TCP; varredura do código sem socket cru/SYN |
| A10 | SNMP | perfil de coleta (finalidade `asset`) recusado como credencial de escopo, só finalidade `discovery` (M7); uma tentativa por credencial; v2c recusado sem a marca; *community* plantada **não** aparece em nenhum quadro/tabela/log/arquivo (e **aparece** quando plantada de propósito: controle) |

| A11 | leitura do Operador e contas de serviço (L4, M9) | Operador com grant do site A só lista/abre o que é do site A; sem grant lista vazia; token de serviço não inicia varredura nem registra candidato (`403 service_token_not_allowed`), e `GET` com token `operator` e grant do dono funciona (controles) |

**B. Verificador de portas**

| # | Cenário | Passa quando |
|---|---|---|
| B1 | alvo fora de escopo / sem grant / forma `asset` com endereço diferente do pacote | recusado nas três camadas; 0 conexões no AGENT |
| B3 | forma `asset` e escopo (H4, L5) | ativo com IP público, 169.254.169.254, 100.100.100.200 ou privado **fora de todo escopo de descoberta** do AGENT: recusado nas três camadas, 0 sockets; ativo dentro de um escopo `enabled` do AGENT e com grant por ativo: aceito (controle); forma `scope` sem `scope_id` ⇒ `422` |
| B2 | resultado | `open`/`closed`/`filtered` (2 s, tempo pausado)/`unreachable`; 16/17 portas; 7ª verificação no minuto `429` |

**C. Topologia**

| # | Cenário | Passa quando |
|---|---|---|
| C1 | proveniência | todo enlace tem origem e observação (ou autor, se manual); inserção sem elas recusada pelo banco |
| C2 | reconciliação | concordância bilateral `high`; unilateral `medium`; troca de porta `replaced`; conflito explícito e resolução; ordem de chegada permutada dá o mesmo grafo |
| C3 | identidade | renomear/trocar IP do ativo mantém enlaces; vizinho com chassis mantém o nó; sem chassis, renome = nó novo (sem inferência) |
| C4 | manual | enlace manual não é sobrescrito por observação; divergência ⇒ conflito |
| C5 | obsolescência e limites | `stale` derivado do instante central (relógio do AGENT adiantado não rejuvenesce); 512/513 vizinhos; grafo 500/501 e agrupamento por site; `truncated` |
| C6 | `refresh` | grant por ativo; `accepted`/`refused` coerentes; AGENT sem o *minor* ⇒ `refused: agent_outdated`; token de serviço só com o grant do dono (M9); nada some |
| C7 | isolamento | mesmo chassis em duas organizações ⇒ nós distintos; IDOR em todas as rotas |
| C9 | vínculo e anúncios forjados (M6) | anúncio unilateral ⇒ `medium` e sugestão; vínculo e `high` só com o enlace reverso do próprio ativo; terceiro forjando o chassis não vincula; 8º/9º nó vizinho não vinculado na porta recusado visivelmente; purga dos obsoletos; Leitor vê o vizinho sem endereço de gestão e sem chassis (L4) |
| C8 | medição | grafo sintético de 1.200 nós/2.000 enlaces: tempo de layout e quadros por segundo **medidos e registrados** (máquina, data), sem limiar |

**D. Terminal da v1: SOMENTE LEITURA (revisão conjunta T7/T8/T9)**

| # | Cenário | Passa quando |
|---|---|---|
| D1 | ticket | reusado, vencido (60 s, tempo pausado), outra organização, outro usuário, sessão web revogada: recusados; ticket certo abre; duas conexões com o mesmo ticket: uma vence; ticket **nunca** na URL/log/auditoria |
| D2 | `Origin` e aperto | ausente, `null`, esquema/porta/host diferentes, `public_url` vazia: recusa antes do aperto; **equivalentes por URL interpretada** (`https://x`, `https://x:443`, `HTTPS://X`) abrem (L2); permessage-deflate não negociado; quadro > 8 KiB / mensagem > 16 KiB fecham; 65º WebSocket não autenticado (global) e 9º por origem ⇒ `429` (M4) |
| D3 | autorização | sem `terminal.open`, grant de outro ativo, vencido, Administrador global e da organização sem grant, **`mode: write` ⇒ `422 terminal_mode_unsupported`**, **token de serviço** (`denied`; controle: sessão humana abre): recusados; matriz T-04 completa |
| D4 | revogação durante a sessão | grant, vínculo, usuário, **organização suspensa**, sessão web, ativo excluído, AGENT deixa de servir: encerra ≤ 10 s com o código certo; sem revogar, segue aberta |
| D5 | leitura imposta e ausência de escrita (H1) | leitura sem credencial somente-leitura ⇒ `409`; com ela abre; vínculo exige **TOTP** e grava a declaração; **mesmo perfil em `asset_credentials` do ativo** ⇒ recusado por gatilho nas duas tabelas (SQL direto e dono) e **o AGENT recusa `READ`** com essa credencial; `INSERT` com `mode = 'write'` ⇒ `CHECK`; o AGENT recusa `mode = WRITE` com assinatura íntegra; a tela rotula "leitura declarada pelo administrador"; **nenhuma escrita é possível pelo terminal na v1** |
| D5-W | escrita (T7-W) | **fora do aceite da OND-05**: só com a decisão do responsável e as condições H5, H6, H7, M1, M13, H1 e a prova E2E do T7-W |
| D6 | gate do AGENT | assinatura (1 byte), rótulo do pacote e da `WriteAuthorization`, chave revogada, replay (inclusive após reinício), endereço ≠ pacote, 127.0.0.1/169.254.169.254/100.100.100.200, porta livre, `mode = WRITE` com assinatura íntegra (`mode_unsupported`), `READ` com credencial também presente na lista de coleta/escrita (H1), chave de host não aprovada (**a persona nunca recebe a senha**), relógio não comprovado, pacote vazio: recusados, **0 sockets** |
| D7 | terminal sem acesso ao hospedeiro | varredura do código sem processo/PTY local; a persona SSH vê só `pty-req`/`shell`; nada de `exec`/encaminhamento |
| D8 | limites e fluxo | N-ésima sessão abre e N+1ª não (usuário, ativo, AGENT, organização) em corrida determinística; `idle_timeout` 10 min e `max_duration` (mínimo entre 4 h e a validade restante do grant, L7) com relógio injetado; saída gigante limita memória e fecha com o código; **navegador sem `ack` ⇒ `slow_consumer` aos 30 s; `ack` inválido ⇒ `protocol_error` (M2)**; fim do fluxo do AGENT fecha em ≤ 1 s; silêncio do SERVER fecha aos 45 s; cliente espera ≥ 20 s por `ready` (M3) |
| D8b | relé não bloqueia o laço gRPC (H3) | **32 sessões no teto de saída** com navegadores lentos: `JobFinish` e *heartbeat* do mesmo fluxo continuam reconhecidos em **limite medido e registrado**; excesso de crédito do AGENT ⇒ `protocol_error` só da sessão; mutação `send().await` falha |
| D9 | reconexão | derrubar o WebSocket fecha a sessão do equipamento; reconectar não reenvia teclas nem retoma; bytes de uma sessão não chegam à outra |
| D10 | AGENT offline | `409 terminal_agent_offline`; a tela mostra indisponível; nenhuma sessão simulada |
| D11 | Telnet | cada chave de DEC-038 desligada sozinha ⇒ recusa; as duas + `telnet_enabled` ⇒ abre; mudar `management_ip` desliga o Telnet; `0xFF` do usuário escapado; `ENVIRON` recusada |
| D12 | gravação | desligada por padrão; ligada: só saída, cifrada com **subchave por (organização, sessão)** e *nonce* = índice do pedaço, adulteração/chave de outra organização/**subchave de outra sessão** detectadas, teto e falha fecham a sessão, operador/leitor `403`, leitura auditada; **download repassado em fluxo pelo WEB sem acumular** (pico de memória medido, nenhum arquivo temporário/log com o texto) (M12) |
| D13 | saída hostil no navegador (E2E Playwright) | OSC 52 não toca o clipboard; a persona **não recebe** nenhuma resposta a consultas; links/título ignorados; colagem multilinha exige confirmação |
| D14 | segredo e auditoria | senha e teclas plantadas: varredura de todas as tabelas, quadros, logs, auditoria e gravação decifrada as **acha** quando plantadas em lugar proibido (controle) e **não** no uso normal; auditoria só com códigos e contagens |
| D15 | SERVER reinicia | sessões `active` viram `closed(server_restart)` ao subir, auditadas |

**E. Transversais**

| # | Cenário | Passa quando |
|---|---|---|
| E1 | matriz de autorização | todas as rotas novas: 4 papéis × própria, outra organização, suspensa, vínculo revogado, sem sessão, sessão revogada |
| E2 | migrações | `migrations_checksums`, `migrate` duas vezes, faixas `0400–0499` e AGENT `0030–0049` sem colisão, contagem de capacidades por `Capability::ALL` |
| E3 | OpenAPI | lint com 0 violações, **inclusive "toda operação declara `x-service-access`"** com os valores desta onda (M9): terminal, `POST` de descoberta/portas/triagem `denied`; `GET` de descoberta/portas/topologia e `topology/refresh` `role` |
| E4 | WEB | as telas T6/T9/T10 sem "Em breve" e sem literais do mockup; gates visuais; `@xterm/headless` só em `devDependencies` e ausente do *bundle* de produção |
| E5 | dependência `chassis_id` (L10) | a pendência 05-D1 consta no `STATUS`; os testes que dependem de `chassis_id` usam fixture e dizem isso no relatório |

### Medições registradas (sem limiar prometido; DEC-015)

Taxa e concorrência reais da descoberta (inícios/s medidos, não só o teto), tempo de 4.096 alvos sintéticos com tempo real curto, latência de revogação do terminal sob N sessões, memória do SERVER/AGENT com saída máxima, tempo de layout e FPS do grafo de 1.200 nós. Cada medição: máquina, SO, data, comando.

### Formato do relatório (`ond05-verificacao.md`)

Por cenário: executado / não executado / impedido (motivo), saída literal do comando, nível de evidência (E2 ou E3, com persona, versão/digest da imagem e hash da fixture), e **mutações** conferidas por hash (as de cada arquivo de tarefa). Banco com `TARANTULA_TEST_REQUIRE_DB=1` informando testes executados × ignorados (LIÇÕES 15). Resultado de subagente é relato, não prova: o Pleno confere o diff e roda o comando (LIÇÕES 19). Seção final "Não provado e dívidas": E4/E5, proxy reverso real com `Upgrade`, CSP completa, múltiplos processos de SERVER, plataformas da matriz, e tudo o que as perguntas abertas ainda não fecharam.

### Migrações

Nenhuma (SERVER `0490` reservado e vazio).

## Aceite de laboratório 13/11/2026

Trilha `LAB`. O laboratório de personas (DEC-042/113/126; hoje em `docs/desenvolvimento/lab-sim/`, não em `tools/lab-sim/`) subiu em Podman, somente loopback e `tarantula-sim-net` (`--internal`), e as suítes que ficavam PULADAS/IMPEDIDAS em todas as ondas rodaram. Relatório completo, comandos, versões e lacunas: [laboratorio-13-11-2026](../../desenvolvimento/homologacao/laboratorio-13-11-2026.md). Tudo é **E3** (persona identificada: imagem `localhost/tarantula-sim-debian:1`, ID `7ba121d89f41`; fixtures sintéticas): "validado em simulador", nunca equipamento, nunca E4/E5.

**Suítes de laboratório (`verificar.py run --suites ...`, `CARGO_TARGET_DIR=C:/tarantula-target-e3`):** `RESUMO: VERDE COM RESSALVAS | passou 87, falhou 0, ignorado 1 | puladas 2 em 2 suíte(s) | impedidas 1`. `catalog_lab` 1, `collector_rest_lab` 4, `collector_ssh_lab` 9, `collector_telnet` 14, `jobs_e2e` 27 (0 ignorados), `schedule_e2e` 9 (1 PULADO, não é de laboratório: calendário), `storage_guard` 15 (1 PULADO no Windows, o ENOSPC físico) e `lab_accept_t11` 8; `collector_snmp_real` continua IMPEDIDA no `verificar` (UDP não alcança o host). Rodados fora do `verificar`: o ENOSPC físico em Linux (tmpfs de 16 MiB: `artifacts` 7, `storage_guard` 15) e `collector_snmp_real` contra as personas SNMP pela rede interna (v2c e v3 SHA/AES `executado`; SHA-256 não executado: a persona só tem SHA-1).

**Cenários do contrato contra personas (`Tarantula-AGENT/tests/lab_accept_t11.rs`, `lab_lldp_t11.rs`):**

| Cenário | Resultado em laboratório | Nível |
|---|---|---|
| D (terminal somente leitura contra SSH com PTY) | `Hub`/`Terminal` do AGENT abre PTY num `sshd` real (persona ad hoc `tarantula_lablab_ssh_pty` com `PermitTTY yes`: as personas padrão têm `PermitTTY no`), prompt e `show version` iguais à fixture, 1 senha no `sshd`, senha fora de quadros e log | E3 |
| D (persona sem PTY) | `pty-req` recusado pelo `sshd` real => abertura fecha com `device_unreachable`, 0 sessões | E3 |
| host key divergente | recusada com `host_key_unapproved` antes de qualquer senha (0 tentativas no `sshd`); controle abre; após reinício da persona (chaves regeneradas) a chave antes aprovada é recusada e a nova, aprovada, abre | E3 |
| falha/queda da persona | `podman stop` no meio da sessão => `device_closed`; persona parada => `device_unreachable` | E3 |
| D (`mode: write`, Telnet, credencial fora da lista) | `mode_unsupported`, `transport_not_allowed`, recusa de credencial; nenhuma senha chega à persona | E3 |
| Telnet desligado por padrão e por organização/ativo (coleta) | 3 combinações incompletas => `telnet_not_allowed`; as duas chaves => a persona Telnet atende | E3 |
| A (descoberta) | `discovery::run` com a rede real do AGENT acha as portas das 3 personas e não a fechada; banner SSH real `OpenSSH_9.2`; escopo exclui 127.0.0.2 | E3 (só TCP) |
| B (port-check) | `open`/`open`/`open`/`closed`; endereço excluído recusado em `admit` | E3 (sem `filtered`/`unreachable`) |
| C (topologia, leitura) | `neighbors::read` contra a persona SNMP: a persona não publica os subtipos da `lldpRemTable`, o AGENT não inventa: 0 vizinhos, `skipped = 2`, `complete = false` | E3 (só o fail-closed) |

### LAB2 (13/11/2026): topologia positiva e bilateral, persona de escrita

Relatório completo, comandos, mutações e o que falta para o ponta a ponta: [laboratorio-2-13-11-2026](../../desenvolvimento/homologacao/laboratorio-2-13-11-2026.md). Imagem das personas reconstruída (`localhost/tarantula-sim-debian:1`, ID `1759d7c8246e`, rótulo `tarantula.sim.src` `b99685c32785cc87`), sem rede (camada `apt` do cache). **A linha "C (topologia, leitura)" da tabela acima descreve a persona ANTIGA (sem subtipos); o estado atual é o desta tabela.**

| Cenário | Resultado em laboratório | Nível |
|---|---|---|
| C (topologia, leitura, caminho positivo) | a persona `snmp-v2c` publica as colunas 4 e 6 da `lldpRemTable`; `neighbors::read` do AGENT devolve **2 vizinhos canônicos**, `skipped = 0`, `complete = true`, e o relatório passa pelo parser do SERVER (rede interna `tarantula-sim-net`) | E3 |
| C (enlace bilateral) | par `snmp-lldp-a`/`-b`: A vê `LAB-LLDP-B` e B vê `LAB-LLDP-A`, mesma porta; as duas observações (as que a regra `high` do SERVER exige) passam pelo parser do SERVER | E3 (a confiança `high` no grafo é do SERVER com banco, E2, **não reexecutada** com persona) |
| C (controle negativo) | comunidade errada FALHA o job, nunca vira "sem vizinhos" | E3 |
| Escrita (OND-04 T15 "E3 com persona de escrita"), `Tarantula-AGENT/tests/lab_write_t15.rs` | persona de escrita de laboratório (rótulo `lab`, modelo `lab.write-ios.*` fora do catálogo) e o AGENT inteiro: aplicar com base comparada e leitura de volta independente, rejeição pelo equipamento (`partial`, nada depois), base mudada (`precondition_failed`, 0 comandos), autorização vencida/de outra chave (0 comandos), queda no meio (`uncertain`, zero reenvio), chave de host trocada em SSH (`host_key_changed`, 0 comandos), cada um com controle positivo | E3 (não é compatibilidade de fabricante) |

**Continua não provado:** ponta a ponta com SERVER real, AGENT real e persona (sem imagens Linux, REST só em loopback, sem roteiro de inscrição/entrega; lista exata na seção 4 do relatório), logo **grant, autorização emitida pelo SERVER, auditoria e WebSocket do terminal contra persona** seguem só em E2.

**Não provado (detalhe no relatório):** terminal ponta a ponta com SERVER real + AGENT real + persona (o AGENT de produção recusa loopback e as personas não são alcançáveis pelo host; falta um AGENT Linux na rede interna com SERVER, mTLS, entrega de pacote/credencial e cliente WebSocket); terminal por Telnet (o AGENT só carrega SSH; o D11 não existe nesta entrega); topologia positiva e LLDP bilateral por persona (a persona não publica subtipos); SNMP de descoberta e SNMP pelo host; ICMP, `filtered`/`unreachable`, L6 (centenas de personas), frota de AGENTs e relógio injetável (extensões da T11 ainda não existem); escrita contra persona (a persona não muta configuração: o "E3 com persona de escrita (T15)" da OND-04 segue sem prova). Os demais cenários do contrato (A1–A11, B1–B3, C1–C9, D1–D15, E1–E5) mantêm a evidência E2 já registrada e **não foram reexecutados** nesta trilha.
