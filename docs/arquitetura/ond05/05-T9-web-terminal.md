> Parte do [CONTRATO-OND-05](../CONTRATO-OND-05.md) (índice, matriz de permissões, regras transversais e perguntas abertas). Um arquivo por tarefa: trilhas paralelas editam arquivos diferentes. **Rascunho (05-T1, revisto em 05-T1b). Revisão do Sênior obrigatória (entrada não confiável no navegador), em conjunto com T7 e T8. Terminal da v1 = SOMENTE LEITURA (decisão do Gerente, provisória): a escrita é o T9-W, fora da v1.**

## WEB: Terminal (05-T9)

Fontes: roadmap 3.5 (estados conectando/ativa/encerrada/indisponível offline; sequências de escape hostis; reconexão não reenvia), [05-T1](05-T1-modelo-de-ameaca-terminal.md) (T-01, T-02, T-10, T-11, T-14, T-23), [05-T7](05-T7-terminal-server.md) (API, WebSocket, vocabulário de encerramento), mockup `docs/referencias/mockups/Tarantula App.dc.html` (aba **Terminal** do detalhe do dispositivo: faixa "Conectado a *host* (*ip*:22) · chave do host verificada · sessão auditada #*n*", prompt `host#`; texto `JetBrains Mono` 12 px, altura de linha 1,7, cores de linha `#D6F0EA`/`#7ACBBD`/`#5F6E69` no extrato lido), ARQUITETURA ("terminal offline aparece indisponível, não como sessão simulada"; estados obrigatórios por jornada), skills `fidelidade-visual`, `impeccable`, `design-taste-frontend`, [03-T20](../ond03/03-T20-web-abas-config.md) (molde das abas). Esta tarefa lê o mockup **por inteiro** antes de implementar e registra os afastamentos no arquivo. O mockup mostra uma sessão **simulada** (linhas fixas): isso **não** se reproduz; a aba só existe com sessão real.

Código (dono WEB; arquivos compartilhados têm o Integrador como único escritor, ver índice): `Tarantula-WEB/resources/js/Components/Terminal.vue`, `Components/AssetTerminalTab.vue` (importada em `Pages/Assets/Show.vue` pelo Integrador), `resources/js/lib/terminal/{session,input,sequences,paste}.ts`, `app/Http/Controllers/TerminalSessionController.php`, `app/Http/Controllers/TerminalRecordingController.php` (repasse em fluxo da gravação, M12), `app/Support/TerminalPanels.php`; testes `tests/Feature/TerminalSessionTest.php`, `tests/js/terminal_*.test.mjs`. Dependências (**aprovadas em DEC-131 #2**, ainda com **relatório de dependência P-01** — licença, tamanho, árvore transitiva — e revisão do Sênior antes do lockfile): `@xterm/xterm` e seu addon de ajuste (`@xterm/addon-fit`) em produção; `@xterm/headless` **só como `devDependency`** (teste; nunca no *bundle* de produção, e a prova de `npm.cmd run build` confere). **Nenhum outro addon** (links, clipboard, imagem, busca, serialize ficam de fora).

### Regras de fronteira (PHP só adapta)

- O controller **repassa** `POST …/terminal-sessions`, `…/close`, `GET …/terminal-sessions`, `GET …/terminal-availability` e `GET/PUT …/terminal-settings`, `…/terminal-credentials` (esta com TOTP, H1) ao SERVER com a sessão do usuário (`ServerApi`). **Não decide** nada (papel, grant, interruptor, TOTP, limite): mostra o erro do SERVER (`403/404/409/422/429/503`) com o texto do código. A UI **esconde** o que o SERVER já disse que não está disponível (`terminal-availability`), e a URL forçada volta `403` sem texto.
- **O PHP não retransmite o WebSocket.** O navegador abre `wss://<origem pública>/api/v1/terminal/ws` direto no SERVER pelo proxy reverso (mesma origem). A resposta do pedido de ticket sai com `Cache-Control: no-store`; o ticket **não** é guardado em sessão PHP, *cache*, *flash*, log, `ServerApi` com registro de corpo, Inertia *props* persistidas nem URL. Teste: varrer logs e sessão do teste atrás de um ticket sentinela.
- **Gravação (M12):** `TerminalRecordingController` **repassa o fluxo** decifrado do SERVER ao navegador **sem acumular**: nem em memória (além de um pedaço), nem em arquivo temporário, *cache*, sessão, log ou corpo registrado pelo `ServerApi`; cabeçalhos `Content-Disposition: attachment`, `X-Content-Type-Options: nosniff`, `Cache-Control: no-store`; não decifra, não interpreta, não guarda. Prova: repasse de uma gravação de 64 MiB com pico de memória do processo PHP **medido e registrado** e prova de que nenhum arquivo temporário nem linha de log contém o texto.
- **Proxy reverso e CSP** (documentar na implantação; prova em E4/OND-07): o proxy repassa `Upgrade`/`Connection`, o subprotocolo `tarantula.terminal.v1` e quadros sem *buffering*; quando a CSP completa existir (hoje só `frame-ancestors 'none'`, `SecurityHeaders.php:22`), `connect-src` precisa permitir o WebSocket da mesma origem. O fragmento de CSP é do Integrador. **A CSP estrita é condição de aceite do terminal de ESCRITA (H7, T9-W)**; na v1 (leitura) segue como hipótese a provar em E4, mas sem ela um XSS na WEB ainda lê o que o terminal mostra (risco declarado, T1, "Fora do modelo" 3).

### A aba Terminal do detalhe do ativo

Consome `GET assets/{a}/terminal-availability` ao abrir a aba e mostra **um** destes estados (nunca uma sessão simulada):

| Estado | Quando | O que a tela mostra |
|---|---|---|
| Indisponível: AGENT offline | `reason = agent_offline` / `asset_not_served` | texto "O AGENT deste ativo está offline; o terminal precisa dele conectado." sem botão de abrir |
| Indisponível: sem permissão | `no_permission` | texto neutro (a aba existe para quem tem `asset.read`; sem grant não há botão) |
| Indisponível: AGENT desatualizado | `agent_outdated` (H2) | "O AGENT deste ativo precisa ser atualizado para oferecer o terminal." sem botão de abrir |
| Leitura indisponível | `no_read_credential` | "Não há credencial somente-leitura para este ativo." (+ link a Credenciais para administrador). **Na v1 não há escrita para cair** |
| Pronto | `read.available` | campo **Motivo** (10–500, contador), transporte (SSH; Telnet com aviso "sem cifra") e botão **Abrir terminal** (**sem** seletor de modo: a v1 é somente leitura); faixa fixa "Sessão de leitura (credencial declarada como somente leitura pelo administrador)" |
| Solicitando / Conectando | `POST` em curso; WebSocket aberto, `hello` enviado, `opening` recebido | indicador; botão **Cancelar**; **espera `ready` por ≥ 20 s** (e mais 20 s a partir de `opening`), nunca menos que os 15 s do SERVER (M3) |
| Ativa | `ready` recebido | terminal; faixa com ativo, `host:porta`, **modo** (Leitura), transporte, "sessão auditada #*id*", aviso **"Sessão gravada"** se `recording`, contagem regressiva até `max_seconds`, aviso de inatividade; botão **Encerrar** |
| Encerrada | `end` recebido ou WebSocket fechado | faixa com o motivo em português (mapa fechado do vocabulário do T7; código desconhecido ⇒ "Sessão encerrada"), saída anterior **somente leitura**, botão **Abrir nova sessão** (volta a "Pronto", **sem** reenviar nada) |
| Recusada | `terminal_open_result` com recusa | motivo em português (assinatura/escopo/endereço ⇒ "Recusada pelo AGENT"; chave de host ⇒ "Chave de host não aprovada"; tempo ⇒ "Relógio do AGENT não comprovado"; etc.) |
| Erro | falha de rede/`5xx` | "Não foi possível abrir o terminal", sem detalhe técnico |

A tela **não** oferece escrita na v1. (T9-W, fora da v1: seletor de modo, TOTP e o texto fixo "Esta sessão permite alterar a configuração do equipamento. Os comandos não passam por prévia nem por política; a sessão é auditada.".) Em organização **suspensa** a aba mostra indisponível; uma sessão ativa recebe `end(organization_suspended)`.

### Cliente do terminal (`lib/terminal/*`, testável sem navegador)

- **`session.ts` (máquina de estados do cliente):** abre o WebSocket com o subprotocolo, envia **`hello` como primeiro quadro com o ticket** (nunca na URL, nunca em `Sec-WebSocket-Protocol`), espera `ready` por **≥ 20 s** (ou, ao receber `{"t":"opening"}`, mais 20 s a partir dele: M3), trata `end`/fechamento, **envia `{"t":"ack","bytes":n}`** depois que `term.write` terminou de processar `n` bytes (agrupado: ≥ 16 KiB ou a cada 100 ms; ≤ 50/s; M2), **não tem reconexão automática** e **não guarda buffer de entrada**: o que foi digitado e não enviado é descartado ao fechar (W9-5). Entrada só é aceita depois de `ready` e de um evento de entrada **do usuário** após ele (não há reenvio programático). `resize` com *debounce*, nos limites do T7.
- **`input.ts`:** o ponto único entre o emulador e o canal: `term.onData` passa por um **filtro de respostas**: dados que começam por `ESC` e **não** pertencem à lista de teclas conhecidas (setas, Home/End, PgUp/PgDn, Insert/Delete, F1–F12, marcadores de colagem `ESC[200~`/`ESC[201~`) são **descartados e contados** (`terminal_reply_blocked`). Quadros de entrada ≤ 8 KiB; taxa ≤ a do T7 (o cliente respeita para não ser derrubado).
- **`sequences.ts`:** registra no `term.parser` **manipuladores que consomem** (retornam `true`, sem resposta) toda sequência que o emulador **responderia** ou que atuaria fora do terminal: OSC 52 (clipboard), OSC 8 (links), OSC 0/1/2 (título), OSC 4/10/11/12 (consulta de cor), CSI `c` (DA1/DA2/DA3), CSI `n` (DSR, inclusive `?`), CSI `t` (janela, inclusive relato de título), CSI `x` (DECREQTPARM), CSI `$p` (DECRQM), CSI `>q` (XTVERSION), DCS `$q` (DECRQSS) e `+q` (XTGETTCAP), e os modos de mouse/foco (DECSET 9, 1000–1006, 1004). A **lista exata** vem do relatório que enumera o que a versão fixada responde; a prova a percorre inteira.
- **`paste.ts`:** colagem **multilinha** (qualquer `\n`/`\r`) pede confirmação mostrando o texto (em modo leitura e escrita); caracteres de controle (exceto `\t`) são removidos; só depois de confirmar o texto é enviado, em quadros ≤ 8 KiB com a cadência do limite de entrada.
- **Terminal (`Terminal.vue`):** opções do `@xterm/xterm`: `scrollback` 5.000 linhas (provisório); `windowOptions` todas desligadas; `linkHandler` nulo; sem addon de links nem de clipboard; **nunca** escrever na área de transferência por código (cópia só por gesto do usuário); escrita da saída em `term.write(bytes)` com *callback* de término que dispara o **`ack`** (o crédito só volta ao AGENT por ele; a contrapressão chega até o SERVER, M2); a saída é sempre dado de terminal, **nunca** HTML (`innerHTML` proibido; rótulos e motivo como texto); título do equipamento ignorado. Fonte `JetBrains Mono` do mockup, tokens do tema (claro/escuro), densidade e responsividade (mobile: teclado virtual e rolagem; sem remover o botão Encerrar).
- **Acessibilidade:** o terminal captura teclas (inclusive Tab); a aba oferece **botão visível "Sair do foco"** e um atalho de liberação de foco a definir pela revisão de acessibilidade (não pode colidir com teclas de equipamento; provisório: botão); modo leitor de tela (`screenReaderMode`) como opção desligada por padrão, com o custo avisado; faixa de estado com `role="status"`; contagem regressiva não anunciada a cada segundo (anúncio a 5/1 min); foco, contraste (DEC-100), teclado e zoom conforme `fidelidade-visual`.

### Matriz (T-04): o que a tela mostra por papel (a decisão é do SERVER)

| Elemento | Admin. global | Admin. org. | Operador | Leitor |
|---|---|---|---|---|
| Aba Terminal | visível (estado conforme `terminal-availability`) | idem | idem | indisponível ("sem permissão") |
| Abrir (leitura) | só com `available` (grant) | idem | idem | — |
| Lista de sessões (`terminal_session.read`) | todas | todas | só as próprias | — |
| Encerrar sessão alheia | sim | sim | — | — |
| Baixar gravação | sim (auditado) | sim | — | — |
| Interruptores (Telnet, gravação) e credencial de leitura (Configurações / ativo; TOTP) | sim | sim | — | — |

Telas de administração do terminal (interruptores, gravação, credencial somente-leitura, lista de sessões) **usam o mesmo design system** (P-02): seção "Terminal" em Configurações da organização e a lista de sessões no detalhe do ativo; sem tela de reprodução (v1). O Integrador acrescenta a entrada de Configurações.

### Invariantes de segurança

- **W9-1 (T-10)** Nenhuma consulta do terminal gera resposta enviada ao equipamento: manipuladores consomem e o filtro de `onData` descarta o resto; prova com o emulador sem cabeça alimentado por cada sequência.
- **W9-2 (T-10)** OSC 52 e qualquer escrita programática na área de transferência: inexistentes; prova: o `navigator.clipboard` instrumentado não é chamado.
- **W9-3 (T-10)** Links e OSC 8 desabilitados; nada vira `<a>`.
- **W9-4 (T-10)** Título e sequências de janela ignorados.
- **W9-5 (T-14)** Sem reconexão automática, sem retomada, sem reenvio: o buffer de entrada é descartado ao fechar; nova sessão = novo pedido, novo motivo (confirmado), novo ticket.
- **W9-6 (T-11)** Colagem multilinha só depois de confirmação; controle removido.
- **W9-7 (T-23)** Saída, motivo, nomes e banners sempre como texto; sem `innerHTML`/`v-html`.
- **W9-8 (T-10, T-12)** Rolagem limitada, escrita com contrapressão (crédito), sem acúmulo ilimitado de saída pendente.
- **W9-9 (T-02)** Ticket só no primeiro quadro; não em URL, `Sec-WebSocket-Protocol`, sessão PHP, *cache*, log ou `localStorage`; resposta `no-store`.
- **W9-10** Modo, transporte, gravação e prazo sempre visíveis; "Sessão gravada" exibido quando `recording`.
- **W9-11 (M2)** O `ack` só é enviado depois do `term.write` consumir os bytes; nunca antes (senão o crédito é inflado e o SERVER perde a contrapressão).
- **W9-12 (M3)** O cliente nunca desiste de abrir antes de 20 s (ou de `opening` + 20 s).
- **W9-13 (M12)** A gravação é repassada em fluxo, sem acúmulo, sem cópia em disco/log/cache.

### Provas exigidas

1. **Sequências hostis** (`tests/js/terminal_sequences.test.mjs`, `@xterm/headless`): cada sequência da lista (OSC 52 com `?` e com dados, OSC 8, títulos, DA1/DA2/DA3, DSR, `CSI 21 t`, DECRQM, XTVERSION, DECRQSS, XTGETTCAP, modos de mouse/foco, ENQ, inundação de 1 MiB de CSI/OSC, linha de 1 MiB, SGR extremo): `onData`/`onBinary` **nunca** dispara com resposta e nada toca o clipboard; **controle positivo:** digitar uma tecla dispara o envio; a lista de respostas bloqueadas pelo filtro é exercitada separadamente (resposta sintética de ESC desconhecida ⇒ descartada e contada).
2. **Sessão** (`terminal_session.test.mjs`, WebSocket falso): `hello` é o primeiro quadro; ticket **ausente** da URL e do subprotocolo; entrada antes de `ready` descartada; queda do WebSocket ⇒ nenhum reenvio, nenhuma reconexão, buffer limpo; `end` com cada código fechado ⇒ texto certo; código desconhecido ⇒ texto genérico; `ready` nunca chega ⇒ falha só **depois** de 20 s (relógio falso: aos 19 s ainda espera; com `opening` aos 14 s, espera até 34 s: M3); `ack` enviado só depois do *callback* de `term.write` e nunca maior que o recebido (M2); **controle positivo:** fluxo completo com entrada e saída.
3. **Colagem:** multilinha não é enviada antes da confirmação; confirmada, é enviada com controle removido; linha única não pede confirmação (controle).
4. **PHP** (`TerminalSessionTest.php`, `ServerApi` falso): gravação repassada em fluxo (sentinela decifrada não aparece em log/sessão/cache/arquivo temporário; pico de memória medido); ticket sentinela **não** aparece em logs/sessão/cache; `Cache-Control: no-store`; erros do SERVER (`403/404/409/429/503`) viram o estado certo; nenhuma decisão local (grant/papel simulados no teste não mudam o resultado); leitor sem botão e URL forçada `403`.
5. **Estados** (um teste visual/DOM por estado do quadro acima, inclusive indisponível offline); sem `v-html`/`innerHTML` (varredura de código).
6. **E2E** (T11, Playwright contra o laboratório): persona hostil imprime OSC 52, consultas e links; o clipboard do navegador permanece intacto e a persona **não recebe** nenhuma resposta; reconexão não reenvia; `Origin` falsificado (outra página) não conecta.
7. **Mutações (5):** remover o consumo de consultas; enviar o ticket na URL; reconexão automática com reenvio; trocar o filtro de `onData` por *pass-through*; enviar o `ack` antes do `term.write` terminar. Cada uma quebra, a suíte falha, restaura, confere por hash.
8. Gates: `php artisan test`, `npm.cmd run typecheck`, `npm.cmd run build`, `vendor/bin/pint --test`; **gates visuais** de `fidelidade-visual` (mesmos viewports e temas do mockup; teclado, foco, zoom, mobile): "aprovação visual" só com comparação renderizada.

### Dívidas previstas e afastamentos do mockup

Reprodução de gravação (fora da v1); lista exata de sequências depende do relatório da versão fixada; atalho de liberação de foco; o mockup não tem seletor de modo, motivo nem TOTP (afastamento necessário, mesmo design system, P-02) nem estado "indisponível"; o mockup mostra prompt e comandos fixos (**não** reproduzidos).

### T9-W — tela de escrita (FORA da v1)

Só com a decisão posterior do responsável (T7, seção T7-W): seletor **Leitura / Escrita**, TOTP **sempre** pedido em escrita (H6), o texto fixo de alteração de configuração, vínculo próprio de credencial de escrita e a **CSP estrita ativa como pré-condição de aceite** (H7: sem ela, um XSS digitaria no terminal como a pessoa). Nada disso é implementado na OND-05.
