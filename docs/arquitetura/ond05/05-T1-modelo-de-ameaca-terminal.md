> Parte do [CONTRATO-OND-05](../CONTRATO-OND-05.md) (índice, matriz de permissões, regras transversais e perguntas abertas). Um arquivo por tarefa: trilhas paralelas editam arquivos diferentes. **Rascunho (05-T1); a revisão do Sênior do modelo de ameaça é obrigatória antes de T7/T8/T9 começarem a integrar. Nada implementado.**

## Modelo de ameaça do terminal remoto (05-T1)

Fontes: DEC-020/021/022/026/035/036/038/071/074/105/118/124/126 #4/128, ARQUITETURA ("Terminal, descoberta e topologia": ticket de uso único, sessão que não reabre nem reenvia teclas, "não é possível garantir classificação de todo comando por simples filtro textual", gravação cifrada e restrita, sequências e links como entrada não confiável), roadmap 3.5 ("segurança do terminal é o item de maior risco do produto"), CONTRATO-OND-04 regra 1 (duas travas da escrita), [LICOES-REVISAO](../../desenvolvimento/LICOES-REVISAO.md) 1, 3, 6, 9, 10, 13, 14. Este arquivo **não** altera contrato: ele diz **o que o desenho precisa impedir** e aponta, para cada ameaça, o invariante numerado onde o contrato a impede (`S7-n` em [T7](05-T7-terminal-server.md), `A8-n` em [T8](05-T8-terminal-agente.md), `W9-n` em [T9](05-T9-web-terminal.md)) e a prova exigida. O que é hipótese está dito como hipótese.

### O que o terminal é (e o que o produto promete)

Uma **sessão interativa autorizada** de uma pessoa com um equipamento, através do AGENT, pelo navegador. A sessão autoriza o **escopo explícito** (organização, ativo, modo, prazo), **não** cada comando (ARQUITETURA). O produto promete: quem abriu, em qual ativo, por quê, quando, por quanto tempo, em qual modo, com qual resultado de encerramento; que a credencial do equipamento nunca sai do AGENT; que uma sessão de leitura não vira escrita por truque de papel; que o AGENT não vira shell do hospedeiro; que uma permissão revogada fecha a sessão em poucos segundos. **Não promete:** impedir um comando destrutivo digitado por quem tem credencial de escrita e as duas travas; classificar comandos; sanitizar o que o equipamento imprime (gravação, quando ligada, guarda o que o equipamento ecoa).

### Ativos a proteger

| # | Ativo | Por quê |
|---|---|---|
| B1 | credencial do equipamento (senha, chave) | com ela se faz tudo; só o AGENT a usa |
| B2 | integridade da configuração do equipamento | a escrita tem duas travas (OND-04, regra 1) |
| B3 | isolamento entre organizações | DEC-013/041 |
| B4 | o hospedeiro do AGENT e a rede em que ele está | posição privilegiada de rede |
| B5 | o SERVER e seu banco | autoridade de papéis, grants, auditoria |
| B6 | o navegador e a área de transferência da pessoa | recebe saída de equipamento não confiável |
| B7 | trilha de auditoria e gravação | prova do que aconteceu; gravação pode conter segredo impresso pelo equipamento |
| B8 | disponibilidade (linhas vty, CPU do AGENT, memória do SERVER) | terminal é canal longo |

### Atores e fronteiras de confiança

```
 Navegador ──(HTTPS, mesma origem)──► Proxy reverso ─┬─► WEB (Laravel; PHP só adapta; emite o pedido de ticket)
 (pessoa, não confiável para                         └─► SERVER  (/api/v1/terminal/ws; autoridade)
  decisão; recebe saída hostil)                              │ relé em memória, fluxo gRPC/mTLS já aberto pelo AGENT
                                                             ▼
                                                           AGENT ──(SSH / Telnet bruto)──► Equipamento (não confiável: saída é dado)
```

Fronteiras: (1) navegador↔SERVER: tudo que vem do navegador é entrada não confiável; (2) SERVER↔AGENT: mTLS, o AGENT valida cada pedido de forma independente (assinatura, escopo, pacote); (3) AGENT↔equipamento: o que o equipamento diz é dado; (4) WEB (PHP)↔SERVER: PHP não decide e **não** vê o WebSocket.

Atores relevantes: A1 usuário autenticado sem grant; A2 Operador só com `terminal.open`; A3 Operador/Administrador com `terminal.open` + `change.apply` (legítimo, porém falível ou malicioso); A4 usuário da organização B; A5 página de outro site (CSWSH) ou XSS na WEB; A6 equipamento hostil ou comprometido; A7 observador de rede; A8 administrador interno que lê gravações; A9 AGENT comprometido (limite do modelo: ver "Fora do modelo"); A10 pessoa que edita o inventário (Operador, DEC-075).

### Decisões de desenho que o modelo exige (detalhe no arquivo indicado)

- **D-1 — escrita no terminal e as duas travas** ([T7](05-T7-terminal-server.md), "Escrita no terminal e as duas travas"). O terminal de escrita **não** contorna `change.apply` nem a autorização assinada: exige o grant `change.apply` **e** uma `TerminalAuthorization` assinada verificada pelo AGENT, mais TOTP, motivo, interruptor da organização desligado por padrão e credencial de escrita; sem *digest* de comando (não é possível: a sessão é interativa). Alternativas apresentadas e recomendação no T7 (A recomendada; B "leitura só na v1" é o corte seguro se o Sênior achar o resíduo alto demais).
- **D-2 — modo leitura imposto pelo equipamento** (Pergunta 1b do índice): leitura só com credencial somente-leitura. Sem isso, `terminal.open` sozinho escreveria configuração (ameaça T-04).
- **D-3 — ticket no primeiro quadro, não na URL** (T7): a URL do WebSocket vai a logs de proxy, histórico e `Referer`; o ticket (uso único, 60 s) segue no primeiro quadro, com tempo e tamanho limitados antes de autenticar.
- **D-4 — sem retomada de sessão** (T7/T9): queda do WebSocket **encerra** a sessão do equipamento; nova sessão exige novo pedido, novo ticket, novo motivo; o navegador **descarta** o que digitou e não confirmou.
- **D-5 — relé em memória, sem fila** (T7/T8): terminal é canal vivo; AGENT offline ⇒ indisponível, nunca sessão simulada nem pedido enfileirado.

### Ameaças (STRIDE) e controles

`Controle` aponta o invariante; `Prova` é o teste exigido (com controle positivo: o caso permitido passa no mesmo cenário). Severidade é a do impacto se o controle faltasse.

| # | Ameaça | Vetor | Controle (invariante) | Prova | Sev. |
|---|---|---|---|---|---|
| T-01 | **CSWSH** (página de outro site abre o WebSocket com a sessão da pessoa) | `new WebSocket(...)` de outra origem; cookie do navegador | S7-1, S7-2: autenticação **só por ticket** (sem cookie), `Origin` igual a `instance.public_url`, ausente/divergente/URL pública não configurada ⇒ recusa antes do aperto; subprotocolo obrigatório | `Origin` errado, ausente, esquema/porta diferentes, `null`; `public_url` vazia: todos recusados; `Origin` correto com ticket válido abre | alta |
| T-02 | **Ticket roubado, reutilizado ou forjado** | URL em log; ticket de outra sessão; força bruta | S7-1: 256 bits, só *hash* guardado, 60 s, uso único atômico, consumido mesmo se a abertura falhar depois, preso a sessão+usuário+sessão web+organização+ativo+modo, nunca em URL, limite de pedidos por usuário | ticket reusado, vencido, de outra organização, de outro usuário, de sessão web revogada: todos recusados; o ticket certo abre; duas conexões concorrentes com o mesmo ticket: uma vence | alta |
| T-03 | **Acesso sem permissão** ou **permissão que sobrevive** à revogação | grant expirado, vínculo/usuário/organização suspensos, sessão web revogada, ativo excluído | S7-3, S7-18: decisão **recalculada** na abertura e a cada ≤ 10 s por rotina única `SECURITY DEFINER`; encerra com código; operador/administrador/global sem grant ⇒ 403 | revogar durante a sessão (cada um dos cinco motivos) com relógio injetado: encerra ≤ 10 s; controle positivo: sem revogar, segue aberta | alta |
| T-04 | **Leitura vira escrita** (bypass de `change.apply`) | `terminal.open` sozinho e comando de configuração digitado | D-2, S7-4, A8-6: leitura só com credencial somente-leitura **referenciada no pacote**; o AGENT recusa leitura com credencial de escrita; sem credencial de leitura, leitura indisponível | pedido de leitura em ativo sem credencial de leitura ⇒ 409; AGENT recebe leitura com credencial `write` ⇒ recusa; mutação que aceita qualquer credencial deve falhar | **crítica** |
| T-05 | **Terminal de escrita como atalho** das duas travas | grant `change.apply` sem autorização assinada; org sem opt-in; sem TOTP | D-1, S7-4, S7-19, A8-1..5: escrita exige interruptor da organização, grant `change.apply` no **mesmo ativo**, TOTP (P-42) com trava `reauth_throttles`, motivo, **e** `TerminalAuthorization` assinada que o AGENT verifica antes de abrir | cada ingrediente removido ⇒ recusa (um por vez, com controle positivo); AGENT sem assinatura/assinatura de outro rótulo/ replay ⇒ recusa; mutações em cada camada | **crítica** |
| T-06 | **Credencial chega ao navegador** ou ao SERVER | quadro, log, resposta, auditoria, gravação | A8-12, S7-8, B5/B1: credencial só no AGENT (`Zeroizing`), `TerminalOpen` leva só `credential_id`; nenhuma resposta/quadro/linha contém segredo | varredura ponta a ponta (todas as tabelas, quadros do WS e do gRPC, auditoria, gravação decifrada) com **senha plantada**; o teste precisa achá-la quando plantada em lugar proibido (controle positivo) | **crítica** |
| T-07 | **O AGENT vira shell do hospedeiro** | `exec`, subprocesso, PTY local, encaminhamento de porta/agente/X11, `subsystem` | A8-7, A8-8: o AGENT só é **cliente** SSH/Telnet; sem `std::process`/`tokio::process`/PTY local; canal só `pty-req`+`shell`; nada de `exec`, `direct-tcpip`, `env`, `subsystem`, X11, agente | teste de código-fonte (varredura do módulo) + teste de comportamento (servidor SSH de laboratório vê só `pty-req`/`shell`); mutação que adiciona `exec` falha | alta |
| T-08 | **SSRF / pivô pelo AGENT** | endereço de gestão alterado para loopback/link-local/metadados/serviço interno; Telnet bruto como "netcat" | A8-4, A8-5: endereço e porta vêm **assinados** (SERVER) e devem igualar o pacote (`management_address`); lista de negação fixa no AGENT (loopback, 0.0.0.0/8, link-local, multicast, 169.254.169.254, classe E); porta = a do transporte do modelo (22/23), nunca do usuário | alvo 127.0.0.1/169.254.x/224.x ⇒ recusa; endereço assinado ≠ pacote ⇒ recusa; controle positivo: IP de laboratório aprovado conecta | alta |
| T-09 | **Credencial Telnet enviada a outro host** | Operador (DEC-075) edita `management_ip` do ativo com Telnet habilitado | Pergunta 15: gatilho em `assets` desliga o Telnet do ativo quando o endereço muda; A8-4 (endereço do pacote); SSH não depende (chave de host aprovada) | mudar IP ⇒ Telnet do ativo desligado e a abertura recusa; reativar por administrador abre; SSH com chave não aprovada nunca envia credencial | alta |
| T-10 | **Saída hostil ataca o navegador** | OSC 52 (escrita na área de transferência), OSC 8 (links), título, respostas a consultas do terminal (DA, DSR, `CSI 21 t`, DECRQSS, cores) que viram **entrada** para o equipamento, inundação de sequências, linha gigante | W9-1..8: sem addon de links/clipboard; OSC 52/8/título ignorados; **consultas não geram resposta** (manipuladores registrados que consomem); rolagem limitada; escrita limitada por janela de crédito; texto, nunca HTML | `@xterm/headless` (ou navegador) alimentado com cada sequência: `onData` **não** dispara; clipboard não é tocado; controle positivo: digitar gera `onData` | alta |
| T-11 | **Colagem maliciosa** (pastejacking) | texto copiado de página hostil com `\n` e comandos | W9-6: colagem multilinha em modo escrita pede confirmação e mostra o texto; caracteres de controle removidos; modo leitura também confirma | colar com `\n` não envia antes da confirmação; confirmação envia | média |
| T-12 | **Negação de serviço** por fluxo de saída/entrada | `cat` de arquivo grande, `show tech`, laço; inundação de entrada | S7-9, A8-10: janelas de crédito ponta a ponta (sem fila ilimitada), taxa e total por sessão (provisórios), consumidor lento encerra, entrada limitada | gerador de saída em laboratório: memória do SERVER/AGENT permanece limitada; fechamento com código `output_limit`/`slow_consumer`; controle positivo: saída normal flui | média |
| T-13 | **Esgotar sessões** (linhas vty, memória) | abrir muitas sessões; tickets em massa | S7-6: limites por usuário, ativo, AGENT, organização e pendentes, contados **atomicamente**; limite de tickets por minuto; ticket sem uso expira em 60 s | corrida determinística (transação aberta): o N+1º não abre; o N-ésimo abre; pedido de ticket 11/min ⇒ 429 | média |
| T-14 | **Reconexão reenvia teclas** / retomada de sessão | WebSocket cai e o cliente reenvia buffer; sessão do equipamento continua órfã | D-4, S7-10, W9-5: queda encerra a sessão do equipamento (`device` fechado pelo AGENT); sem retomada; navegador descarta entrada não confirmada; ticket novo por sessão | derrubar o WS: sessão fecha em ≤ 10 s; reconectar com o mesmo ticket falha; nova sessão não recebe bytes da anterior | alta |
| T-15 | **Confusão entre sessões/AGENTs** (bytes de uma sessão na outra) | id de sessão adivinhado; quadro de AGENT errado; sessão de AGENT substituída (DEC-124) | S7-7, A8-9: quadros presos a (id da sessão, época do fluxo do AGENT, organização); quadro de outro AGENT/época/organização ignorado e contado; fim do fluxo mata as sessões | dois usuários/dois AGENTs em paralelo: nenhum byte cruza; AGENT errado envia `TerminalData` de sessão alheia ⇒ ignorado; controle positivo: o AGENT certo entrega | alta |
| T-16 | **Auditoria evadida ou com conteúdo** | sessão sem registro de abertura; teclas na auditoria; queda do SERVER deixa sessão "ativa" | S7-13: auditoria de abertura **antes** de fluir dado e de encerramento sempre (inclusive por supervisor no boot); só códigos e contagens; nunca teclas, saída, comando | varredura do conteúdo plantado; matar o SERVER no meio: sessão `closed(server_restart)` ao subir; controle positivo | alta |
| T-17 | **Gravação vira vazamento** | administrador lê gravação com segredo impresso por `show running-config`; gravação sem cifra; chave comum | S7-12: desligada por padrão, **só saída**, AEAD com chave dedicada por organização, AAD (organização, sessão, índice), leitura só administrador e auditada, falha de gravação fecha a sessão; aviso visível "sessão gravada" | gravação decifra só com a chave certa; chave de outra organização falha; byte trocado/removido/reordenado detectado; leitor/operador 403; leitura auditada | média |
| T-18 | **Relógio** | AGENT com relógio adiantado/atrasado estende a janela de início | A8-3: janela de início julgada por tempo comprovado (DEC-036): não comprovado ⇒ recusa imediata (`time_unproven`; não há fila); duração por relógio monotônico; SERVER mede pelo instante central | relógio injetado nos dois lados; controle positivo | média |
| T-19 | **Downgrade para Telnet** ou fallback silencioso | SSH indisponível ⇒ tenta Telnet | S7-15: sem fallback; Telnet só com **duas** chaves (DEC-038) + `telnet_enabled` do terminal (Pergunta 15); aviso permanente de transporte sem cifra | SSH recusado não abre Telnet; Telnet com uma chave desligada ⇒ recusa (cada chave sozinha, com controle positivo com as duas ligadas) | média |
| T-20 | **MITM no enlace AGENT↔equipamento** | chave de host trocada | A8-6b: SSH só com impressão digital **aprovada** no pacote (03-T5); sem TOFU no terminal; chave revogada ⇒ recusa; Telnet não tem proteção (risco aceito e rotulado) | chave não aprovada ⇒ `host_key_unapproved` **antes** de qualquer credencial; aprovada ⇒ abre | alta |
| T-21 | **Injeção por IAC (Telnet)** | usuário digita bytes `0xFF` para forjar comandos Telnet; equipamento negocia opção que vaza (NEW-ENVIRON) | A8-11: todo `0xFF` do usuário é escapado; o AGENT só aceita as opções ECHO, SGA, TTYPE e NAWS e recusa as demais (inclusive `ENVIRON`), subnegociação ≤ 512 bytes | entrada com `0xFF` não produz negociação; `ENVIRON` oferecido ⇒ `WONT`; controle positivo: NAWS funciona | média |
| T-22 | **Insider apaga rastro** ou encerra sessão alheia | administrador encerra sessão sem registro; operador encerra a de outro | S7-13, matriz: `terminal_session.terminate` auditada com ator e alvo; dono encerra a própria; operador não encerra alheia | matriz de autorização; auditoria presente | baixa |
| T-23 | **XSS/HTML via saída ou rótulos** (motivo, nome de ativo, título) | texto do equipamento ou da pessoa renderizado como HTML | regra transversal 6; W9-7: sempre texto; motivo passa pela varredura de segredos e filtro de controle no SERVER | motivo/banner com `<script>` aparece literal | média |
| T-24 | **Pergunta de produto por trás** | — | Perguntas 1b, 4, 11, 13–16 do índice | — | — |

### Fora do modelo (riscos residuais declarados)

1. **SERVER comprometido** assina `TerminalAuthorization` e lê a saída em memória: a assinatura protege contra quadro forjado, repetido ou desviado, **não** contra o SERVER inteiro (mesma limitação de `WriteAuthorization`, 04-T7). Mitigação parcial: o AGENT confere pacote, endereço, credencial e chave de host por conta própria.
2. **AGENT comprometido** vê a credencial e toda a sessão. DEC-030 já registra que isolamento lógico não protege contra comprometimento do processo.
3. **Navegador comprometido** (extensão, malware) lê a sessão e digita comandos como a pessoa; o modo escrita exige TOTP e interruptor, não resolve isso.
4. **Comando destrutivo legítimo** de quem tem as duas travas: o modo escrita é uma escrita **sem *digest* de comando** (D-1). Residual aceito e rotulado; mitigado por credencial/privilégio do equipamento, motivo, TOTP, prazo, gravação opcional e auditoria. Depois de uma sessão de escrita o SERVER emite `terminal.write_session_closed` para recoleta (T7).
5. **Telnet** transmite credencial e conteúdo em claro (RFC 4248 3, ARQUITETURA): risco aceito por DEC-038, desligado por padrão.
6. **Saída ecoa segredo** (equipamento imprime a configuração com segredo): a gravação (se ligada) o guarda; por isso é restrita e cifrada. A sanitização por modelo vale para coleta, **não** para terminal.
7. **Negação de serviço por quem tem grant:** limites contêm, não eliminam.

### Provas mínimas consolidadas (cada uma é pedida no arquivo da tarefa)

Ticket (reuso, vencido, outra organização, outro usuário, sessão web revogada); `Origin` (cinco variações); revogação durante a sessão (grant, vínculo, usuário, organização suspensa, sessão web) com encerramento ≤ 10 s; concorrência em corrida determinística; leitura sem credencial de leitura; escrita sem cada ingrediente; AGENT recusa assinatura inválida/rótulo trocado/replay/endereço divergente/alvo negado/chave de host não aprovada; varredura de segredo ponta a ponta; sequências hostis sem resposta e sem clipboard; reconexão não reenvia; nenhum byte cruza sessões; gravação cifrada com adulteração detectada; auditoria sem conteúdo. **Mutações** (até 8 por tarefa) nos predicados de segurança: `Origin`, uso único do ticket, revalidação periódica, credencial de leitura, interruptor de escrita, assinatura/rótulo, endereço do pacote, consumo de resposta a consulta no navegador.

### Hipóteses a medir ou confirmar (não são evidência)

- Latência de revogação ≤ 10 s é **limite de projeto** (periodicidade da revalidação), não medida sob carga.
- Que o proxy reverso do cliente repasse `Upgrade` sem remover `Sec-WebSocket-Protocol` e sem *buffering* de quadros: precisa de documentação de implantação e prova em E4 (OND-07).
- Que `@xterm/xterm` não emita respostas a consultas com a configuração escolhida: provar com `@xterm/headless` **e** no navegador (E2E) antes de afirmar.
- Que a CSP final da WEB permita `connect-src` ao WebSocket da mesma origem em todos os navegadores da matriz: depende da CSP completa (G2).

### Revisão do Sênior

*(a preencher pelo Sênior: arquivo:linha, evidência × hipótese; achados entram aqui, nunca em arquivo alheio)*
