> Parte do [CONTRATO-OND-05](../CONTRATO-OND-05.md) (índice, matriz de permissões, regras transversais e perguntas abertas). Um arquivo por tarefa: trilhas paralelas editam arquivos diferentes. **Rascunho (05-T1).**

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

**A. Descoberta**

| # | Cenário | Passa quando |
|---|---|---|
| A1 | alvo fora do escopo | API `422`; `INSERT` direto recusado; pedido **forjado** ao AGENT recusa o job inteiro com **0 sockets** (espião); alvo dentro do escopo e do grant funciona |
| A2 | exclusão e lista de negação | IP excluído, 127.0.0.1, 169.254.169.254, multicast nunca sondados, mesmo com escopo que os inclua |
| A3 | grant | sem grant (Administrador global e da organização incluídos) recusa; grant `site` de outro site não cobre; grant vencido não inicia |
| A4 | duas organizações, faixa sobreposta, AGENT compartilhado | candidatos separados; nenhum campo (inclusive MAC) cruza; relatório da outra organização recusado |
| A5 | candidatos e ambiguidade | `known` por serial; `ambiguous` (dois ativos; só IP); registro `create`/`link` idempotente sob corrida; `create` em `known` recusado |
| A6 | taxa, concorrência, teto | ≤ 50 inícios/s e ≤ 64 simultâneas (tempo pausado, contador); `effective_hosts` 4.096 aceito e 4.097 recusado; nada perdido nas recusas |
| A7 | cancelamento e janela | novo IP não é sondado após cancelar (≤ 1 s); lote parcial chega; janela fechando ⇒ `partial`; tempo não comprovado não inicia |
| A8 | queda e durabilidade | AGENT morto no meio: lotes não confirmados reenviados com o mesmo `seq`, sem duplicar; disco cheio pausa **nova** execução sem perder o pendente |
| A9 | ICMP sem privilégio | sem permissão: `icmp_unavailable` e a vivacidade segue por TCP; varredura do código sem socket cru/SYN |
| A10 | SNMP | uma tentativa por credencial; v2c recusado sem a marca; *community* plantada **não** aparece em nenhum quadro/tabela/log/arquivo (e **aparece** quando plantada de propósito: controle) |

**B. Verificador de portas**

| # | Cenário | Passa quando |
|---|---|---|
| B1 | alvo fora de escopo / sem grant / forma `asset` com endereço diferente do pacote | recusado nas três camadas; 0 conexões no AGENT |
| B2 | resultado | `open`/`closed`/`filtered` (2 s, tempo pausado)/`unreachable`; 16/17 portas; 7ª verificação no minuto `429` |

**C. Topologia**

| # | Cenário | Passa quando |
|---|---|---|
| C1 | proveniência | todo enlace tem origem e observação (ou autor, se manual); inserção sem elas recusada pelo banco |
| C2 | reconciliação | concordância bilateral `high`; unilateral `medium`; troca de porta `replaced`; conflito explícito e resolução; ordem de chegada permutada dá o mesmo grafo |
| C3 | identidade | renomear/trocar IP do ativo mantém enlaces; vizinho com chassis mantém o nó; sem chassis, renome = nó novo (sem inferência) |
| C4 | manual | enlace manual não é sobrescrito por observação; divergência ⇒ conflito |
| C5 | obsolescência e limites | `stale` derivado do instante central (relógio do AGENT adiantado não rejuvenesce); 512/513 vizinhos; grafo 500/501 e agrupamento por site; `truncated` |
| C6 | `refresh` | grant por ativo; `accepted`/`refused` coerentes; nada some |
| C7 | isolamento | mesmo chassis em duas organizações ⇒ nós distintos; IDOR em todas as rotas |
| C8 | medição | grafo sintético de 1.200 nós/2.000 enlaces: tempo de layout e quadros por segundo **medidos e registrados** (máquina, data), sem limiar |

**D. Terminal (revisão conjunta T7/T8/T9)**

| # | Cenário | Passa quando |
|---|---|---|
| D1 | ticket | reusado, vencido (60 s, tempo pausado), outra organização, outro usuário, sessão web revogada: recusados; ticket certo abre; duas conexões com o mesmo ticket: uma vence; ticket **nunca** na URL/log/auditoria |
| D2 | `Origin` | ausente, `null`, esquema/porta/host diferentes, `public_url` vazia: recusa antes do aperto; correto abre |
| D3 | autorização | sem `terminal.open`, grant de outro ativo, vencido, Administrador global e da organização sem grant, operador só com `terminal.open` pedindo escrita: recusados; matriz T-04 completa |
| D4 | revogação durante a sessão | grant, vínculo, usuário, **organização suspensa**, sessão web, ativo excluído, AGENT deixa de servir: encerra ≤ 10 s com o código certo; sem revogar, segue aberta |
| D5 | leitura × escrita | leitura sem credencial somente-leitura ⇒ `409`; com ela abre e **o AGENT recusa leitura com credencial de escrita**; escrita exige interruptor, grant `change.apply` no mesmo ativo, TOTP, motivo e a `TerminalAuthorization`; cada ingrediente removido ⇒ recusa; **nenhuma** escrita pelo terminal sem as duas travas |
| D6 | gate do AGENT | assinatura (1 byte), rótulo do pacote e da `WriteAuthorization`, chave revogada, replay (inclusive após reinício), endereço ≠ pacote, 127.0.0.1/169.254.169.254, porta livre, chave de host não aprovada (**a persona nunca recebe a senha**), relógio não comprovado, pacote vazio: recusados, **0 sockets** |
| D7 | terminal sem acesso ao hospedeiro | varredura do código sem processo/PTY local; a persona SSH vê só `pty-req`/`shell`; nada de `exec`/encaminhamento |
| D8 | limites e fluxo | N-ésima sessão abre e N+1ª não (usuário, ativo, AGENT, organização) em corrida determinística; `idle_timeout` 10 min e `max_duration` 4 h com relógio injetado; saída gigante limita memória e fecha com o código; consumidor lento fecha; fim do fluxo do AGENT fecha em ≤ 1 s; silêncio do SERVER fecha aos 45 s |
| D9 | reconexão | derrubar o WebSocket fecha a sessão do equipamento; reconectar não reenvia teclas nem retoma; bytes de uma sessão não chegam à outra |
| D10 | AGENT offline | `409 terminal_agent_offline`; a tela mostra indisponível; nenhuma sessão simulada |
| D11 | Telnet | cada chave de DEC-038 desligada sozinha ⇒ recusa; as duas + `telnet_enabled` ⇒ abre; mudar `management_ip` desliga o Telnet; `0xFF` do usuário escapado; `ENVIRON` recusada |
| D12 | gravação | desligada por padrão; ligada: só saída, cifrada, adulteração/chave de outra organização detectadas, teto e falha fecham a sessão, operador/leitor `403`, leitura auditada |
| D13 | saída hostil no navegador (E2E Playwright) | OSC 52 não toca o clipboard; a persona **não recebe** nenhuma resposta a consultas; links/título ignorados; colagem multilinha exige confirmação |
| D14 | segredo e auditoria | senha e teclas plantadas: varredura de todas as tabelas, quadros, logs, auditoria e gravação decifrada as **acha** quando plantadas em lugar proibido (controle) e **não** no uso normal; auditoria só com códigos e contagens |
| D15 | SERVER reinicia | sessões `active` viram `closed(server_restart)` ao subir, auditadas |

**E. Transversais**

| # | Cenário | Passa quando |
|---|---|---|
| E1 | matriz de autorização | todas as rotas novas: 4 papéis × própria, outra organização, suspensa, vínculo revogado, sem sessão, sessão revogada |
| E2 | migrações | `migrations_checksums`, `migrate` duas vezes, faixas `0400–0499` e AGENT `0030–0049` sem colisão, contagem de capacidades por `Capability::ALL` |
| E3 | OpenAPI | lint com 0 violações |
| E4 | WEB | as telas T6/T9/T10 sem "Em breve" e sem literais do mockup; gates visuais |

### Medições registradas (sem limiar prometido; DEC-015)

Taxa e concorrência reais da descoberta (inícios/s medidos, não só o teto), tempo de 4.096 alvos sintéticos com tempo real curto, latência de revogação do terminal sob N sessões, memória do SERVER/AGENT com saída máxima, tempo de layout e FPS do grafo de 1.200 nós. Cada medição: máquina, SO, data, comando.

### Formato do relatório (`ond05-verificacao.md`)

Por cenário: executado / não executado / impedido (motivo), saída literal do comando, nível de evidência (E2 ou E3, com persona, versão/digest da imagem e hash da fixture), e **mutações** conferidas por hash (as de cada arquivo de tarefa). Banco com `TARANTULA_TEST_REQUIRE_DB=1` informando testes executados × ignorados (LIÇÕES 15). Resultado de subagente é relato, não prova: o Pleno confere o diff e roda o comando (LIÇÕES 19). Seção final "Não provado e dívidas": E4/E5, proxy reverso real com `Upgrade`, CSP completa, múltiplos processos de SERVER, plataformas da matriz, e tudo o que as perguntas abertas ainda não fecharam.

### Migrações

Nenhuma (SERVER `0490` reservado e vazio).
