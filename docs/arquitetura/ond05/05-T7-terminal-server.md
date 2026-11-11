> Parte do [CONTRATO-OND-05](../CONTRATO-OND-05.md) (índice, matriz de permissões, regras transversais e perguntas abertas). Um arquivo por tarefa: trilhas paralelas editam arquivos diferentes. **Rascunho (05-T1, revisto em 05-T1b). Revisão do Sênior obrigatória (terminal é o item de maior risco do produto), em conjunto com T8 e T9. Decisão do Gerente (provisória até a resposta do responsável): o terminal da v1 é SOMENTE LEITURA; a escrita é o passo separável T7-W, fora da v1.**

## Terminal no SERVER (05-T7)

Fontes: [05-T1](05-T1-modelo-de-ameaca-terminal.md) (ameaças T-01…T-27 e a seção "Revisão do Sênior"; cada invariante abaixo responde a uma), [05-T0](05-T0-protocolo.md) (mensagens, *minor* negociado), DEC-020/021/022/026/035/036/038/071/074/105/118/124/126 #4/128/131, P-50 (provisório), CONTRATO-OND-04 regra 1 e [04-T5](../ond04/04-T5-mudancas.md)/[04-T7](../ond04/04-T7-autorizacoes-escrita.md) (só relevantes ao T7-W), 03-T5 (chaves de host), 03-T6 (Telnet), 03-T9/T10 (credenciais), 02-T13 (pacote e chave de assinatura), 02-T16 (presença do AGENT), ARQUITETURA ("Terminal, descoberta e topologia"). Código novo: `Tarantula-SERVER/src/terminal.rs` (domínio, estados, revalidação), `terminal_api.rs` (REST), `terminal_ws.rs` (WebSocket e relé), `terminal_recording.rs`, migrações `0450_terminal.sql` e `0452_terminal_recording.sql` (a `0451` é a correção da revisão), `tests/terminal.rs`, `tests/terminal_ws.rs`, `tests/terminal_recording.rs`. Fonte de verdade do que o código já tem: `agents.rs` (o fluxo do AGENT tem um canal de saída por sessão; `PROTOCOL_MINOR` em `agents.rs:62`, minor negociado em `agents.rs:970`), `authorization.rs:435` (`Target::Asset`), `authorization.rs:262` (`role_rule`: `TerminalOpen` e `ChangeApply` já são `NeedsGrant` para Operador e Administrador da organização), `instance.rs:42` (`public_url`), `http.rs`/`axum 0.8.9` (**sem** a feature `ws`; sem `tungstenite` no lockfile).

### O que é

Uma **sessão de terminal** liga uma pessoa (navegador) a um ativo (equipamento) por um **AGENT que já tem fluxo aberto com o SERVER**. O SERVER é a autoridade: emite o ticket, aceita o WebSocket, decide e **recalcula** a autorização, assina a `TerminalAuthorization` que o AGENT confere, faz o relé de bytes com janelas de crédito, aplica limites, audita e (opcional) grava a **saída** cifrada. O AGENT abre o SSH/Telnet para o equipamento (T8). O PHP só repassa o pedido do ticket (regra transversal 12); **nunca** vê o WebSocket. **Na v1 a sessão é somente leitura** (ver "Modo da v1").

### Princípios

- **Sessão online, sem fila e sem retomada.** AGENT sem fluxo vivo ⇒ `409 terminal_agent_offline` e nenhuma linha de ticket; AGENT sem o *minor* de protocolo necessário ⇒ `409 terminal_agent_outdated` (H2); sessão cujo fluxo do AGENT cai ⇒ encerrada (`agent_lost`); o WebSocket cair encerra a sessão do equipamento (D-4 do T1).
- **Leitura é a única modalidade da v1** e a barreira é o **privilégio da credencial no equipamento** (H1), não texto filtrado nem rótulo. Escrita é o T7-W: outro passo, outra decisão, outras condições.
- **Autorização recalculada, nunca em cache:** na criação, na abertura do WebSocket e a cada ≤ 10 s (provisório, escolha do contrato) por **uma** rotina de banco (`terminal_session_check`).
- **O SERVER guarda só o que a auditoria precisa**: metadados da sessão e contagens de bytes. Teclas e saída **não** são persistidas nem registradas; a única exceção é a gravação opcional (saída cifrada).
- **O relé nunca bloqueia o laço gRPC do AGENT** (H3; "Relé").
- **Falha fechada** (índice, regra 4): vocabulário, tamanho ou limite fora do contrato ⇒ recusa com código estável, auditada.

### Modo da v1: somente leitura; a escrita é um passo separado (decisão do Gerente, provisória)

A regra 1 da OND-04 diz que escrever em equipamento exige **duas travas independentes**: o grant `change.apply` de quem confirma **e** uma `WriteAuthorization` assinada que o AGENT verifica. Essa assinatura foi desenhada para **ações tipadas e conhecidas de antemão** (`action_digest`); um terminal interativo **não pode** ter *digest*. As alternativas estudadas no rascunho:

| | Alternativa | Situação |
|---|---|---|
| A | terminal de escrita com `change.apply` **e** autorização assinada própria (`TerminalAuthorization` modo `WRITE`), TOTP, motivo, interruptor da organização e credencial de escrita; sem *digest* de comando (residual aceito) | **passo separado T7-W/T8-W/T9-W, fora da v1.** Só entra com decisão posterior do responsável e com **todas** as condições da seção "T7-W" abaixo |
| **B** | terminal **somente leitura** na v1; escrita só pelo fluxo de mudança da OND-04 | **adotada para a v1 (provisória)**: nenhuma exceção à regra 1; resíduo de "comando destrutivo legítimo" do T1 deixa de existir na v1 |
| C | escrita só com `change.apply` (sem assinatura) | descartada: viola a regra 1 |
| D | o terminal de escrita cria uma `change` da OND-04 | descartada: reabriria a OND-04 e o estado `uncertain` de uma sessão interativa é sempre verdadeiro |

**Na v1 a escrita não existe em nenhuma camada:** `POST …/terminal-sessions` aceita `mode` ausente ou `"read"`; `"write"` ⇒ `422 terminal_mode_unsupported`. `terminal_sessions.mode` tem `CHECK (mode = 'read')` (o T7-W a relaxa por migração própria, com a revisão do Sênior). Não há `write_enabled` em `terminal_settings` na v1 (nenhum interruptor morto). O AGENT recusa `mode = WRITE` na `TerminalAuthorization` (`mode_unsupported`, T8). A tela não mostra seletor de modo, TOTP de escrita nem o aviso de escrita (T9).

**Relação com DEC-020/035/036/026:** o terminal **não** usa `offline_ok` nem os tetos de escrita offline (a autorização é de **início**, janela de 120 s, provisória; a sessão vive no máximo `max_seconds`, que **nunca passa da validade restante do grant `terminal.open`** e é o mínimo entre 4 h, o teto da organização e essa validade; L7); não existe terminal com SERVER isolado. Tempo não comprovado no AGENT ⇒ **recusa imediata** `time_unproven`. Expiração do pacote/credencial (DEC-026) ⇒ recusa.

### Modo leitura: credencial somente-leitura, disjunta das de coleta e escrita (Pergunta 1b; H1)

Um terminal interativo não classifica comando por texto (ARQUITETURA). A barreira da leitura é o **privilégio da credencial no equipamento**: o administrador vincula ao ativo até **2 credenciais somente-leitura** (`terminal_read_credentials`, `credential.manage`, perfis de finalidade `asset` e tipo `ssh_password`, `ssh_key` ou `telnet_password`). O SERVER **não consegue verificar** o privilégio no equipamento; portanto:

1. **Declaração auditada (H1):** vincular (ou trocar) a credencial de leitura exige **TOTP** (trava `reauth_throttles`) e grava a **declaração** do administrador ("este usuário do equipamento só tem privilégio de leitura") com autor e instante em `terminal_read_credentials` e em `terminal_read_credentials.updated` na auditoria. A tela rotula o resultado **"leitura declarada pelo administrador"** (não "somente leitura verificada").
2. **Disjunção (H1):** o mesmo perfil de credencial **não** pode estar, ao mesmo tempo e **no mesmo ativo**, em `terminal_read_credentials` e em `asset_credentials` (as da coleta e das mudanças da OND-04): **gatilho nas duas tabelas** (inserir em uma quando existe na outra, mesma organização e ativo ⇒ recusa; a API devolve `409 credential_not_disjoint`), com teste por SQL direto e pelo dono do schema. O gatilho em `asset_credentials` toca tabela de outra onda: o Integrador confere quem mais escreve nela (LIÇÕES 12) e o Sênior revisa.
3. **O AGENT recusa `READ` quando o `credential_id` aparece na lista de escrita do pacote** (`AssetAssignment.credentials` do ativo): `refused_credential` (T8, A8-6). É a terceira camada; vale mesmo com assinatura válida.
4. Sem credencial de leitura vinculada: `409 terminal_no_read_credential` (leitura indisponível; **na v1 isso é o fim**: não há escrita para cair). As credenciais entram no pacote (`terminal_read_credentials`, campo aditivo do T0) para chegarem ao cofre do AGENT.

Alternativas B/C da Pergunta 1b no índice (filtro de comandos; leitura só como rótulo) seguem descartadas.

### Estados da sessão

`pending` (criada, com ticket) → `connecting` (ticket consumido no WebSocket; autorização recalculada; `TerminalOpen` enviado ao AGENT) → `active` (AGENT confirmou o canal com o equipamento) → `closed`. Também: `pending → expired` (ticket não usado em 60 s), `connecting → refused` (o AGENT recusou ou falhou ao conectar), `connecting → closed` (usuário/revogação antes de abrir). Finais: `closed`, `refused`, `expired`. Proibido: voltar de estado, sair de final, passar de `pending` a `active`. Duas camadas: condição no `UPDATE` **e** gatilho (`terminal_sessions_guard`), com teste de cada transição proibida, inclusive por SQL direto e pelo dono do schema; `ended_at`, `close_reason`, contagens e `mode` não mudam depois do estado final.

**`close_reason`** (lista fechada; vocabulário também do quadro `TerminalClose`): `user_closed`, `idle_timeout`, `max_duration`, `grant_revoked`, `membership_revoked`, `user_suspended`, `organization_suspended`, `session_revoked` (sessão web), `asset_unavailable`, `admin_terminated`, `agent_lost`, `server_restart`, `server_shutdown`, `device_closed`, `device_unreachable`, `authentication_failed`, `host_key_unapproved`, `credential_unavailable`, `login_flow_missing`, `agent_busy`, `time_unproven`, `refused_scope`, `output_limit`, `input_limit`, `slow_consumer`, `recording_failed`, `recording_limit`, `protocol_error`. Código desconhecido recebido do AGENT ⇒ `protocol_error` (nunca texto livre do AGENT).

### Ticket e WebSocket (protocolo com o navegador)

1. **Pedido (`POST …/terminal-sessions`).** O SERVER recalcula: papel/vínculo/organização ativa, `terminal.open` **no mesmo ativo**, credencial de leitura, transporte (SSH padrão; Telnet só com as duas chaves de DEC-038 **e** `terminal_settings.telnet_enabled`), AGENT que serve o ativo (um só; senão `409 asset_not_served`/`asset_agent_ambiguous`) com fluxo vivo **e *minor* negociado suficiente** (`409 terminal_agent_outdated`, H2), ativo em `active` ou `maintenance`, limites, motivo. Cria a sessão `pending` e o ticket: **256 bits aleatórios**, só o SHA-256 gravado, validade **60 s** pelo instante central, preso a (sessão, usuário, sessão web, organização, ativo, modo). Devolve `{id, state, mode, transport, ticket, ticket_expires_at, ws_path: "/api/v1/terminal/ws", subprotocol: "tarantula.terminal.v1", idle_seconds, max_seconds, recording}`. **`Idempotency-Key` obrigatória; uma repetição devolve a sessão sem o ticket** (`ticket: null`), pois o segredo não é guardado: o cliente abre outra sessão com outra chave. Sessões `pending` não contam no limite de ativas, mas têm teto próprio.
2. **WebSocket (`GET /api/v1/terminal/ws`, fora de `/organizations/{o}/`).** Tudo abaixo é decidido **antes do aperto e antes de `on_upgrade`** (quem falha não aloca buffer nem estado de sessão):
   - **Teto de WebSockets não autenticados** (aceitos e ainda sem `hello` válido): **64 no total e 8 por endereço de origem da conexão** (escolha do contrato; M4); excedido ⇒ `429` antes do aperto. Atrás do proxy reverso do cliente todos os navegadores compartilham o endereço do proxy: o teto **global** é o que protege; o por-origem só vale para acesso direto (a configuração de proxy confiável fica para E4/OND-07; conferir como o limite de tentativas de login obtém o endereço).
   - **`Origin`** presente e igual a `instance.public_url` **comparados como URL interpretada** (L2): esquema, host em minúsculas e porta com o padrão do esquema (`https://x`, `https://x:443` e `HTTPS://X` são a mesma origem); `Origin` com caminho, credencial, consulta ou fragmento, `null`, ausente, ou `public_url` ausente/inválida ⇒ recusa. **Comparação textual é proibida.**
   - `Sec-WebSocket-Version: 13`; subprotocolo `tarantula.terminal.v1` obrigatório; **nenhuma extensão é negociada** (permessage-deflate desligado: sem compressão, sem bomba de descompressão; M4); `max_frame_size` **8 KiB** e `max_message_size` **16 KiB** no transporte (valem antes do esquema de quadros; M4). Nenhum cookie é lido.
   - O primeiro quadro (texto, ≤ 1 KiB, em até **5 s**) é `{"t":"hello","ticket":"…"}`; o ticket é consumido por `UPDATE … SET used_at … WHERE used_at IS NULL AND expires_at > clock_timestamp() RETURNING` (atômico) e **fica consumido mesmo se a abertura falhar depois**. **Imediatamente depois** o SERVER envia `{"t":"opening"}` (M3). Em seguida recalcula a autorização (rotina única), assina a `TerminalAuthorization`, envia `TerminalOpen` ao AGENT e espera `TerminalOpenResult` por até **15 s** (provisório). Falha ⇒ `refused` com o código.
3. **Dados.** Cliente→SERVER: binário = bytes de entrada (≤ 8 KiB por quadro); texto `{"t":"resize","cols":C,"rows":R}` (20–500 × 5–200), `{"t":"ping"}` (≤ 1/s), `{"t":"ack","bytes":n}` (**M2**, abaixo), `{"t":"close"}`. SERVER→cliente: texto `{"t":"opening"}` (M3), `{"t":"ready", …}` (modo, transporte, prazos, `recording`), binário = saída (≤ 16 KiB por quadro), `{"t":"notice","code":"idle_warning","seconds":60}`, `{"t":"end","code":"<close_reason>"}` seguido do fechamento do WebSocket. Quadro de tipo desconhecido, texto fora do esquema ou tamanho acima do limite ⇒ `protocol_error`.
   - **Tempo de espera do cliente (M3):** o SERVER espera o AGENT até 15 s, logo o cliente **não pode** desistir antes: espera `ready` por **≥ 20 s** ou, ao receber `{"t":"opening"}`, por mais 20 s a partir dele; enquanto isso mostra "Conectando". (O rascunho dizia 10 s no cliente contra 15 s no SERVER: o cliente falhava em sessões que o SERVER ainda abriria.)
   - **Crédito e `ack` (M2):** o SERVER só envia saída ao navegador enquanto `enviado_não_confirmado < janela` (256 KiB). O navegador envia `{"t":"ack","bytes":n}` **depois** que `term.write` terminou de processar `n` bytes (agrupado: ≥ 16 KiB ou a cada 100 ms, o que vier primeiro). `n` é inteiro de 1 até a janela; a soma acumulada de `ack` **nunca** excede a de bytes enviados; ≤ 50 `ack` por segundo; qualquer violação ⇒ `protocol_error`. **Só o `ack` devolve crédito ao AGENT** (`TerminalWindow` do SERVER para o AGENT). **`slow_consumer`:** `enviado_não_confirmado` na janela cheia sem nenhum `ack` por 30 s ⇒ encerra com `slow_consumer`.
4. **Sem retomada.** Fechado o WebSocket (por qualquer lado) a sessão termina e o AGENT fecha o equipamento; o ticket não reabre nada.

### Relé SERVER↔AGENT (mensagens aditivas, definidas pelo [05-T0](05-T0-protocolo.md))

`ServerFrame`: `TerminalOpen`, `TerminalData`, `TerminalResize`, `TerminalClose`, `TerminalWindow`. `AgentFrame`: `TerminalOpenResult`, `TerminalData`, `TerminalClose`, `TerminalWindow`. Todos levam `session_id` (16 bytes); o SERVER só entrega um quadro do AGENT à sessão cujo (`session_id`, **época do fluxo do AGENT**, organização) coincide; senão ignora e conta (S7-7). `TerminalWindow{session_id, bytes}` concede **crédito** ao outro lado (janela inicial 256 KiB, provisória): o AGENT só envia saída enquanto houver crédito e o SERVER só o concede quando o navegador confirma por `ack` (contrapressão ponta a ponta, S7-9). O relé fica em um **registro em memória** por (AGENT, época) em `agents.rs` (dono: T7); sem fila persistente.

**O relé nunca bloqueia o laço gRPC do AGENT (H3; S7-20).** O laço que lê os quadros do AGENT também reconhece `JobFinish`, `JobProgress`, *heartbeat* e demais quadros de controle; se ele esperar (`.await` em canal cheio) um navegador lento, **todas as coletas e a presença do AGENT** param. Requisitos (a estrutura de código é do Pleno, o comportamento é do contrato):

1. Entrega de saída do AGENT à sessão: **`try_send`** para um buffer **por sessão**, limitado pela janela de crédito (256 KiB ÷ 16 KiB por quadro = 16 quadros). Buffer cheio significa que o AGENT descumpriu o crédito ⇒ **`protocol_error` dessa sessão** (fecha só ela); o laço nunca espera.
2. Envio ao AGENT (entrada, `TerminalResize`, `TerminalWindow`, `TerminalClose`): o canal de saída do fluxo é compartilhado com `JobReply` e demais quadros de controle; os quadros de terminal usam **fila própria limitada** (`try_send`; cheia ⇒ encerra a sessão com `input_limit`) e os **quadros de controle têm prioridade** (vaga reservada ou fila separada com seleção enviesada para o controle): terminal nunca ocupa o canal inteiro.
3. Nenhum bloqueio, `sleep` ou E/S de banco síncrona no laço por causa de sessão de terminal; a persistência de contagens e `terminal_session_check` rodam em tarefa própria.

**`TerminalOpen`** `{session_id, authorization (envelope assinado), cols, rows}`. **`TerminalAuthorizationBody`** (assinado; Ed25519 da chave que já assina o pacote, **rótulo de domínio próprio** `tarantula/terminal-authorization/signature/v1\0`, distinto do rótulo do pacote e do da `WriteAuthorization`; o AGENT verifica **antes** de decodificar qualquer campo):

| Campo | Conteúdo |
|---|---|
| `id` | 16 bytes aleatórios; **uso único** no AGENT |
| `session_id`, `organization_id`, `agent_instance_id`, `asset_id` | só vale para essa sessão, organização, AGENT e ativo |
| `user_id` | informativo (registro local do AGENT) |
| `mode` | `READ` (**a única aceita na v1**; o formato já comporta `WRITE` para o T7-W sem mudar o corpo) |
| `transport`, `host`, `port` | `ssh` \| `telnet`; **endereço de gestão e porta decididos pelo SERVER** (porta = a do transporte do modelo, 22/23 por padrão; nunca do usuário) |
| `credential_id` | o perfil a usar: um de `terminal_read_credentials` |
| `idle_seconds`, `max_seconds` | tetos que o AGENT **também** aplica (relógio monotônico) |
| `issued_at`, `not_before`, `valid_until` | segundos Unix do SERVER; **janela de início** de 120 s (provisório): `valid_until − issued_at ≤ MAX_TERMINAL_START_SECONDS` |

### Limites (P-50 e escolhas do contrato; **todos provisórios**, não capacidade medida, DEC-015)

| Item | Valor | Origem |
|---|---|---|
| Validade do ticket | 60 s, uso único | roadmap 3.5 |
| Inatividade (**entrada** do usuário; saída não conta) | 10 min | P-50 |
| Duração máxima | **mínimo entre 4 h, o teto da organização e a validade restante do grant `terminal.open`** (no T7-W: dos **dois** grants, L7) | P-50; grant: DEC-118 (8 h padrão) |
| Sessões simultâneas por usuário (por organização) | 3 | P-50 |
| Por ativo / por AGENT / por organização | 2 / 32 / 20 | escolha do contrato |
| Sessões `pending` por usuário | 5 | escolha do contrato |
| Pedidos de ticket por usuário | 10 por minuto (`429`) | escolha do contrato |
| WebSockets não autenticados | 64 global / 8 por endereço de origem | escolha do contrato (M4) |
| Transporte WebSocket | `max_frame_size` 8 KiB, `max_message_size` 16 KiB, sem extensões | escolha do contrato (M4) |
| Quadro de entrada / entrada sustentada / rajada | 8 KiB / 64 KiB/s / 256 KiB | escolha do contrato |
| Quadro de saída / saída sustentada / rajada / total por sessão | 16 KiB / 1 MiB/s / 4 MiB / 256 MiB | escolha do contrato |
| Janela de crédito (cada sentido) | 256 KiB | escolha do contrato |
| `ack` | ≥ 16 KiB ou 100 ms; ≤ 50/s | escolha do contrato (M2) |
| Consumidor lento (janela cheia sem `ack`) | 30 s ⇒ `slow_consumer` | escolha do contrato |
| Revalidação | a cada ≤ 10 s | escolha do contrato (**limite de projeto**, não medido) |
| `hello` / abrir no AGENT / espera do cliente | 5 s / 15 s / ≥ 20 s | escolha do contrato (M3) |
| Motivo | 10–500 caracteres, sem controle, varredura de segredos (`git_export::scan`) | escolha do contrato |

Reduzir é permitido por organização (`terminal_settings`: inatividade ≤ 10 min, duração ≤ 4 h); **ampliar não** (teto do código).

### Revalidação, revogação e encerramento

Rotina de banco **única** `terminal_session_check(session)` (`SECURITY DEFINER`, `search_path` fixo, `PTA20`) devolve `null` ou o `close_reason`: usuário suspenso, vínculo revogado ou organização suspensa/removida, sessão web revogada/expirada (15 min de inatividade e 8 h absolutas: política aprovada para prova, AGENTS.md, OND-01), `terminal.open` já não cobrindo o ativo no instante, ativo fora de `active`/`maintenance` ou excluído, AGENT já não servindo o ativo, inatividade/duração vencidas. O relé a chama a cada ≤ 10 s e a cada comando de controle; ao receber motivo, envia `TerminalClose` ao AGENT, `end` ao navegador e fecha, **sem esperar** o AGENT. **A organização suspensa encerra as sessões** (DEC-071 protege trabalho aceito com recibo; terminal é canal vivo: exceção declarada, Pergunta 11). Ao subir, `terminal_sessions_close_orphans` fecha toda sessão `connecting/active` com `server_restart` (auditado). Entrada do usuário renova a atividade da sessão web no máximo 1/min (Pergunta 16), nunca a saída.

### Gravação opcional (desligada por padrão)

`terminal_settings.recording_enabled` (administrador, TOTP ao ligar). Decidido por sessão **na abertura** (a mudança da política não altera sessão em curso, e a sessão gravada informa `recording: true` ao navegador, que exibe o aviso, W9-10). Grava **apenas a saída** (o que o equipamento imprimiu, inclusive o eco do que a pessoa digitou; **nunca** os bytes de entrada, para não guardar o que se digita em prompts sem eco).

- **Cifra (M12):** AES-256-GCM (`ring`) em pedaços de 32 KiB. A chave mestra é dedicada, `TARANTULA_RECORDING_KEY` (64 hex, distinta das outras; ausente ⇒ gravação não pode ser ligada, `503 recording_unavailable`). **Subchave por (organização, sessão):** HKDF-SHA256 (mestra, `info = "tarantula/terminal-recording/v1" ‖ organization_id ‖ session_id`) ⇒ chave de 256 bits **só dessa sessão**; o *nonce* de 96 bits é o **índice do pedaço** (4 bytes zero ‖ índice de 64 bits big-endian), **nunca aleatório**: com subchave por sessão e índice estritamente crescente, não há reuso de par (chave, *nonce*) e não depende de sorte; o contador é do SERVER (um escritor por sessão). AAD = (organização, sessão, índice, marca de "final"), de modo que troca, remoção ou reordenação falham; sem "final" a gravação é rotulada incompleta. Teto 64 MiB por sessão (provisório): ao atingir, **encerra** a sessão (`recording_limit`); falha de gravação encerra (`recording_failed`): organização que grava **não** tem sessão sem gravação.
- **Onde fica e por quê:** em **PostgreSQL** (`terminal_recording_chunks`), e não em artefatos locais do SERVER (padrão de DEC-044), porque (a) isolamento por organização com RLS `FORCE` e FK composta já é a regra do produto e arquivos locais exigiriam outro mecanismo de isolamento; (b) a purga por retenção é **atômica com os metadados** e o gatilho de imutabilidade (sem `UPDATE`/`DELETE` fora da rotina de purga) é do banco; (c) *backup* e restauração ficam consistentes com a sessão que descrevem. Custo declarado: 64 MiB × sessões gravadas ocupam o banco e o WAL (dimensionamento **não medido**, risco (f)); se a medição reprovar, a alternativa é artefato local cifrado com a mesma subchave e AAD, mantendo no banco só o índice (decisão do Gerente com o Sênior; nada muda no formato).
- **Leitura e entrega (M12):** `GET /api/v1/organizations/{o}/terminal-sessions/{id}/recording`, só `terminal_recording.read` (administrador), auditada **antes do primeiro byte**, resposta `application/x-ndjson` com `Content-Disposition: attachment`, `X-Content-Type-Options: nosniff` e `Cache-Control: no-store`. O SERVER decifra **pedaço a pedaço** (memória limitada a um pedaço) e transmite em fluxo. **Quem entrega o download:** a rota do WEB (`TerminalRecordingController`, T9) **repassa o fluxo** do SERVER ao navegador **sem acumular**: nem em memória (além de um pedaço), nem em arquivo temporário, *cache*, sessão, log ou corpo registrado pelo `ServerApi`; ela não decifra, não interpreta e não guarda. Alternativa não adotada: ticket de download de uso único resgatado direto no SERVER (mais superfície). **Sem reprodução na WEB** na v1.
- Retenção 30 d (Pergunta 14/17), purga item a item (um item ruim não para o lote, LIÇÕES 8). A gravação **não** é sanitizada: o equipamento pode imprimir segredo; por isso é restrita e cifrada.

### Dados (migração 0450; gravação em 0452)

`terminal_settings` (organização, `telnet_enabled` **false**, `recording_enabled` **false**, `idle_seconds`, `max_seconds`, `revision`; ausência de linha = padrões; **sem `write_enabled` na v1**), `terminal_read_credentials` (organização, ativo, perfil, prioridade, **`declared_by`, `declared_at`** (H1); FK composta; gatilho: finalidade `asset`, tipo compatível, ≤ 2 por ativo, mesma organização, **disjunta de `asset_credentials` do mesmo ativo**, e o gatilho simétrico em `asset_credentials`), `terminal_sessions` (id, organização, ativo, usuário, sessão web, AGENT, `mode` com `CHECK (mode = 'read')`, `transport`, `reason`, `state`, `close_reason`, `credential_id`, prazos, `bytes_in`/`bytes_out`, `recording`, `revision`, instantes por `clock_timestamp()`), `terminal_tickets` (SHA-256, sessão, `expires_at`, `used_at`; purga 24 h), `terminal_recordings` e `terminal_recording_chunks` (0452: runtime só `INSERT`; sem `UPDATE`/`DELETE` fora da rotina de purga). RLS `FORCE`, FKs compostas, `PTA20` em toda rotina; rotinas: `terminal_session_create`, `terminal_ticket_consume`, `terminal_session_check`, `terminal_session_transition`, `terminal_close_orphans`, `terminal_purge`. **Gatilho em `assets`** (Pergunta 15a): mudar `management_ip` de um ativo desliga `asset_transport_policy.telnet_enabled` dele (conservador também para a coleta Telnet; a migração e o gatilho são do T7 e o Sênior revisa por tocarem tabela de outra onda; conferir quem mais escreve nelas, LIÇÕES 12).

### API (sob `/api/v1/organizations/{o}/`, salvo indicação)

| Rota | Capacidade | Efeito |
|---|---|---|
| `POST assets/{a}/terminal-sessions` | `terminal.open` (grant cobrindo o ativo) | corpo `{mode?: "read", reason, transport?, cols?, rows?}`; `Idempotency-Key`; `201` com o ticket (uma vez); `mode: "write"` ⇒ `422 terminal_mode_unsupported` |
| `GET assets/{a}/terminal-availability` | `asset.read` (qualquer membro) | só para a tela, **sem ticket e sem efeito**: `{agent_online, read: {available, reason?}, telnet_available}` calculado pelo SERVER **para quem pergunta** (grant, credencial de leitura, AGENT vivo e com *minor* suficiente, elegibilidade do ativo); `reason` de lista fechada (`agent_offline`, `agent_outdated`, `no_permission`, `no_read_credential`, `telnet_not_allowed`, `not_eligible`, `asset_not_served`). É informação, nunca autorização: a abertura recalcula tudo |
| `GET terminal-sessions`, `GET terminal-sessions/{id}` | `terminal_session.read` | cursor; filtros `state`, `asset`, `user` (só administrador), `mode`; detalhe sem bytes, sem credencial |
| `POST terminal-sessions/{id}/close` | dono (só vínculo) ou `terminal_session.terminate` | idempotente: `202` fechando, `200` já fechada |
| `GET terminal-sessions/{id}/recording` | `terminal_recording.read` | NDJSON decifrado em fluxo; audita; `404` se não gravada |
| `GET|PUT terminal-settings` | `terminal_policy.manage` | `If-Match`; ligar `telnet_enabled` ou `recording_enabled` exige TOTP (trava `reauth_throttles`); desligar não; audita |
| `GET|PUT assets/{a}/terminal-credentials` | `credential.manage` | lista (≤ 2) de credenciais somente-leitura; `If-Match`; **TOTP** (H1) e declaração; `409 credential_not_disjoint` |
| `GET /api/v1/terminal/ws` | ticket (sem cookie) | `Upgrade`; protocolo acima |

`401` → `404` → `403` → `400`. Códigos de Problem Details: `terminal_agent_offline`, `terminal_agent_outdated`, `terminal_no_read_credential`, `terminal_telnet_not_allowed`, `asset_not_served`, `asset_agent_ambiguous`, `asset_not_terminal_eligible`, `credential_not_disjoint` (todos `409`), `terminal_mode_unsupported` (`422`), `terminal_limit_reached` (`429`, `Retry-After`, `scope`: `user\|asset\|agent\|organization\|tickets\|unauthenticated`), `reauthentication_failed` (`403`) e `reauthentication_locked` (`429`) (os da OND-04), `recording_unavailable` (`503`). Resposta sem permissão é `403` genérico (sem dizer se o motivo é grant ou papel).

**Contas de serviço (DEC-131 #3; M9):** **todas** as operações de terminal (pedido do ticket, WebSocket, disponibilidade, sessões, encerramento, gravação, política e credenciais) declaram `x-service-access: denied` (`403 service_token_not_allowed`): token não abre terminal, não resgata ticket e não lê gravação, qualquer que seja o papel da conta ou o dono. A WEB não oferece "terminal por token". Prova em T11/E1 com controle positivo (a mesma rota com sessão humana autorizada responde conforme o contrato).

### Matriz (T-04)

| Capacidade | Admin. global | Admin. org. | Operador | Leitor |
|---|---|---|---|---|
| `terminal.open` (leitura) | G | G | G | — |
| `terminal_session.read` | A* | A | P | — |
| `terminal_session.terminate` | A* | A | — (a própria: sempre) | — |
| `terminal_recording.read` | A* | A | — | — |
| `terminal_policy.manage` (Telnet, gravação, tetos) | A* | A | — | — |
| `credential.manage` (credencial de leitura) | A* | A | — | — |

Cada linha entra em `tests/authorization_matrix.rs` (4 papéis × própria, outra organização, suspensa, vínculo revogado, sem sessão, sessão revogada, **e a coluna "token de serviço" = negado**), mais IDOR: sessão da organização B por id ⇒ `404`.

### Auditoria (DEC-105: só ids, códigos e contagens; **nunca** teclas, saída, comando ou credencial)

`terminal.session_created` (`terminal_session_id`, `mode`, `transport`, `reason` após a varredura, `grant_id`), `terminal.ticket_rejected` (agregado por minuto, motivo: `expired\|used\|unknown\|origin\|binding\|limit`; nunca o ticket), `terminal.session_opened`, `terminal.session_refused` (`close_reason`), `terminal.session_closed` (`close_reason`, `duration_seconds`, `bytes_in`, `bytes_out`), `terminal.session_terminated` (ator e alvo), `terminal.recording_read`, `terminal_settings.updated`, `terminal_read_credentials.updated` (com a declaração e o uso de TOTP). Abertura é auditada **antes** de fluir dado; encerramento sempre (inclusive pelo supervisor). Chaves novas na lista fechada de `details` (`audit_read.rs:57`): `terminal_session_id`, `mode`, `transport`, `close_reason`, `bytes_in`, `bytes_out`, `duration_seconds`, `recording`, `limit_scope`.

### Eventos (outbox)

`terminal.session_opened`, `terminal.session_closed` (≤ 64 KiB, idempotentes). `terminal.write_session_closed` pertence ao T7-W.

### Invariantes de segurança

- **S7-1 (T-02)** Ticket: 256 bits, só SHA-256 guardado, 60 s, uso único atômico, consumido mesmo se a abertura falhar, preso a sessão+usuário+sessão web+organização+ativo+modo, nunca em URL, no máximo 10 pedidos/min por usuário.
- **S7-2 (T-01, L2)** `Origin` igual a `instance.public_url` **como URL interpretada**, antes do aperto e de `on_upgrade`; ausente/divergente/`public_url` vazia ⇒ recusa; subprotocolo obrigatório; nenhum cookie lido; autenticação só por ticket.
- **S7-3 (T-03)** Autorização recalculada na criação, na abertura e a cada ≤ 10 s pela rotina única; revogação encerra com código.
- **S7-4 (T-04, H1)** Leitura só com credencial somente-leitura **declarada com TOTP**, **disjunta** da de coleta/escrita por gatilho nas duas tabelas e recusada pelo AGENT se constar na lista de escrita do pacote. Na v1 não existe modo escrita em nenhuma camada (`CHECK` no banco, `422` na API, recusa no AGENT).
- **S7-5 (D-5)** Sem AGENT com fluxo vivo (e *minor* suficiente) não há sessão nem ticket; fim do fluxo do AGENT encerra (`agent_lost`).
- **S7-6 (T-13)** Limites por usuário, ativo, AGENT, organização e `pending`, contados sob trava no banco (corrida provada com transação aberta).
- **S7-7 (T-15)** Quadros presos a (sessão, época do fluxo, organização); o que não coincide é ignorado e contado; nenhum byte cruza sessões.
- **S7-8 (T-06)** Teclas e saída não são persistidas nem logadas (exceto a gravação cifrada); buffers de entrada em tipo zeroizado e `Debug` redigido; credencial nunca passa pelo SERVER.
- **S7-9 (T-12)** Controle de fluxo por crédito **confirmado por `ack`**; taxa e total por sessão; consumidor lento encerra; sem fila ilimitada.
- **S7-10 (T-14)** Sem retomada: ticket e WebSocket não reabrem sessão; `hello` em 5 s e ≤ 1 KiB antes de autenticar; WebSocket fechado encerra a sessão.
- **S7-11** Inatividade e duração aplicadas no SERVER **e** assinadas para o AGENT.
- **S7-12 (T-17)** Gravação: decidida na abertura; só saída; AEAD com **subchave por (organização, sessão)**, *nonce* = índice do pedaço e AAD completa; falha/teto encerram; leitura só de administrador, auditada, entregue em fluxo sem acúmulo.
- **S7-13 (T-16)** Auditoria de abertura antes do dado e de encerramento sempre; supervisor fecha órfãs no boot.
- **S7-14** Máquina de estados em duas camadas; finais imutáveis.
- **S7-15 (T-19)** Transporte pedido é o usado: sem *fallback* SSH→Telnet; Telnet exige as duas chaves de DEC-038 e `telnet_enabled` do terminal; mudar o endereço de gestão desliga o Telnet do ativo.
- **S7-17** O PHP não decide e não vê o WebSocket; a UI esconde o que o SERVER negaria.
- **S7-18 (T-03)** Suspender usuário/organização ou revogar vínculo/sessão web encerra as sessões ≤ 10 s; organização suspensa recusa novas.
- **S7-19 (T-05)** `TerminalAuthorization` com rótulo de domínio **próprio**; o corpo de pacote ou de `WriteAuthorization` assinado com o rótulo errado não vale (prova com um corpo **íntegro** assinado com o rótulo do pacote, como em 04-T7, senão a mutação sobrevive).
- **S7-20 (T-25, H3)** O relé nunca bloqueia o laço gRPC: `try_send` por sessão limitado pelo crédito; excesso ⇒ `protocol_error` da sessão; quadros de controle com prioridade.
- **S7-21 (T-26, M4)** Antes do aperto: teto de WebSockets não autenticados (global e por origem), `Origin`, sem extensões, `max_frame_size`/`max_message_size`.
- **S7-22 (T-12, M2)** `ack` definido e validado; `slow_consumer` mede janela cheia sem `ack`.
- **S7-23 (T-27, H2)** Sessão só abre com AGENT de *minor* suficiente; senão `409 terminal_agent_outdated`.
- **S7-24 (M9)** Terminal fechado a token de serviço (`x-service-access: denied`).

### Provas exigidas

`tests/terminal.rs` (banco, `TARANTULA_TEST_REQUIRE_DB=1`), `terminal_ws.rs` (WebSocket real em loopback com AGENT falso que fala o protocolo), `terminal_recording.rs`. Cada recusa com **controle positivo** no mesmo cenário.

1. **Ticket:** reuso, vencido, outra organização, outro usuário, sessão web revogada, consumido por duas conexões simultâneas (uma vence), consumido e a abertura falha (continua consumido), nunca presente em URL/log/auditoria.
2. **Origin e aperto:** ausente, `null`, esquema diferente, porta diferente, host diferente, `public_url` vazia: recusa; **equivalentes que um texto compararia diferente** (`https://x`, `https://x:443`, `HTTPS://X`) abrem; `Origin` com caminho/credencial: recusa. Extensão `permessage-deflate` oferecida: **não** negociada. Quadro de 8 KiB + 1 ⇒ fecha; mensagem de 16 KiB + 1 ⇒ fecha. O 65º WebSocket não autenticado e o 9º do mesmo endereço ⇒ `429` (o 64º/8º passam: controle). Uma conexão que falha no `Origin` **não** aloca sessão nem entra na contagem.
3. **Autorização:** sem grant, grant de outro ativo/escopo, grant vencido (relógio injetado), Administrador global e da organização **sem** grant (recusados), organização B, organização suspensa, vínculo revogado, **token de serviço** (`403 service_token_not_allowed`; sessão humana igual ⇒ aceita): `403`/`404` conforme a ordem; todos os papéis na matriz.
4. **Revogação durante a sessão** (um teste por motivo: grant, vínculo, usuário, organização suspensa, sessão web, ativo excluído, AGENT deixa de servir): encerra ≤ 10 s com o código certo; sem revogar, segue aberta. Corrida determinística com transação aberta (a revogação em curso vence a abertura).
5. **Leitura e a ausência de escrita:** leitura sem credencial de leitura ⇒ `409`; com ela, abre; `mode: "write"` ⇒ `422`; `INSERT` direto com `mode = 'write'` pelo runtime **e** pelo dono ⇒ `CHECK` recusa; vincular credencial de leitura sem TOTP / com TOTP reusado / TOTP errado 5× (`429`, controle positivo: código certo após o bloqueio) / credencial que já está em `asset_credentials` do ativo ⇒ recusa (`409 credential_not_disjoint`), **por SQL direto nas duas tabelas e pelo dono**; declaração gravada com autor; motivo curto ou com segredo plantado ⇒ recusa.
6. **Limites:** o N-ésimo abre e o N+1º não (usuário, ativo, AGENT, organização, `pending`, tickets/min), em corrida determinística; saída acima da taxa/total fecha com o código; entrada acima do limite fecha.
7. **Crédito e `ack` (M2):** navegador falso que **não** envia `ack` ⇒ `slow_consumer` aos 30 s (relógio injetado); `ack` maior que o enviado, `n = 0`, > 50/s ⇒ `protocol_error`; `ack` correto devolve crédito e a saída segue (controle).
8. **Relé não bloqueia o laço (H3):** (a) AGENT falso envia mais que o crédito ⇒ `protocol_error` **só daquela sessão** e as demais seguem; (b) **32 sessões no teto de saída** (1 MiB/s cada) com navegadores lentos e, **no mesmo fluxo gRPC**, `JobFinish` e *heartbeat* continuam **reconhecidos**: a latência de reconhecimento é **medida e registrada** (máquina, data, comando) e o teste falha acima do limite fixado no próprio teste a partir da medição de base (sem limiar prometido no contrato, DEC-015); (c) controle positivo: sem terminal, a mesma latência de base. Mutação: trocar `try_send` por `send().await` faz (b) falhar.
9. **Relé (isolamento):** dois AGENTs e dois usuários em paralelo, quadro de sessão/AGENT/época/organização errado ignorado; AGENT cai ⇒ `agent_lost`; SERVER reinicia ⇒ órfãs fechadas.
10. **Protocolo (H2):** AGENT com *minor* abaixo do necessário ⇒ `409 terminal_agent_outdated`, nenhuma linha de ticket, `availability` com `agent_outdated`; com o *minor* suficiente abre (controle).
11. **Espera do cliente (M3):** AGENT falso que demora 14 s a responder: o SERVER envia `opening` e depois `ready`; o cliente (T9) com relógio falso **não** desiste antes de 20 s.
12. **Gravação:** cifra e decifra; byte trocado, pedaço removido ou reordenado, chave de outra organização, **subchave de outra sessão da mesma organização**, "final" ausente: detectados; *nonce* nunca repetido numa sessão (teste: índices estritamente crescentes por sessão, inclusive após falha e retomada do escritor); teto fecha a sessão; falha de gravação fecha; Operador/Leitor ⇒ `403`; leitura auditada **antes** do primeiro byte; o repasse do WEB não acumula (T9, prova de memória com gravação de 64 MiB); sem entrada na gravação (teclas plantadas não aparecem).
13. **Segredo ponta a ponta:** senha de equipamento e teclas plantadas; varredura de **todas** as tabelas, quadros do WebSocket, auditoria e logs; o teste precisa achá-las quando plantadas num lugar proibido (controle positivo).
14. **Estados:** cada transição proibida por SQL direto e pelo dono; finais imutáveis; migração duas vezes e `migrations_checksums`.
15. **Telnet:** uma chave desligada de cada vez ⇒ recusa; as duas + `telnet_enabled` ⇒ abre; mudar `management_ip` desliga o Telnet do ativo e a abertura recusa.
16. **Assinatura:** o envelope é verificável por um verificador independente (o do AGENT); adulterado em 1 byte, rótulo do pacote e rótulo da `WriteAuthorization`, chave revogada: recusados.

**Mutações (8; quebrar, ver falhar, restaurar, conferir por hash):** (1) `Origin` comparado como texto/não comparado; (2) uso único do ticket (`UPDATE` sem `used_at IS NULL`); (3) `terminal_session_check` sem a validade do grant; (4) leitura aceita credencial que está em `asset_credentials` (disjunção); (5) `try_send` trocado por `send().await` no relé (H3); (6) rótulo de domínio igual ao do pacote; (7) contagem de limite sem a trava (não atômica); (8) AAD/*nonce* da gravação sem organização/sessão/índice. Se uma sobreviver, vira teste novo com controle positivo ou sobrevivente justificado.

### T7-W — terminal de escrita (FORA da v1; só com decisão posterior do responsável)

Nada desta seção é implementado na OND-05. Ela registra **o que o passo separado precisa** para não reabrir a discussão. O T7-W, o T8-W e o T9-W são tarefas próprias (migrações reservadas `0453–0457`; AGENT `0042–0044`), com revisão do Sênior própria e **todas** as condições abaixo:

1. **Emissão atômica (H5):** rotina `terminal_write_authorization_issue(session)` (`SECURITY DEFINER`, `search_path` fixo, `PTA20`) que, **na mesma transação**, **recalcula** `terminal.open` **e** `change.apply` cobrindo o **mesmo** ativo, `write_enabled` da organização, o **TOTP consumido** (passo único por `consume_totp_step` + trava `reauth_throttles`) e as listas de credencial (escrita ≠ leitura), e **grava uma linha imutável** (`terminal_write_authorizations`: corpo e *hash*). O assinador (`WriteSigner`) **só assina a linha que a rotina devolve**; nunca monta o corpo a partir de entrada do chamador. Mutação: assinar um corpo sem passar pela rotina.
2. **TOTP incondicional (H6):** em sessão de escrita o TOTP é **sempre** exigido, **sem seguir** `change_settings.totp_required` (P-42): desligar P-42 não pode abrir escrita interativa sem segundo fator.
3. **CSP estrita como gate (H7):** a escrita só é aceita com a CSP completa da WEB ativa (`script-src` sem `unsafe-inline`/`unsafe-eval`, `connect-src` à mesma origem): um XSS na WEB digitaria no terminal como a pessoa. Gate G2 conforme o Gerente (nota em T1: no repositório o G2 de `ond02-verificacao.md` é PKI/chaves; confirmar o rótulo).
4. **M1** do relatório do Sênior (condição do T7-W; o texto do achado vive no relatório do Sênior, não neste contrato) e **H1** reforçado: credenciais de escrita em vínculo **próprio** (`terminal_write_credentials`), disjuntas das de leitura.
5. **`asset_credentials` não é herdada (L9):** a coleta e as mudanças da OND-04 usam `asset_credentials`, e o administrador as concedeu **para coleta**, não para um shell interativo. O terminal de escrita **não** reaproveita esse vínculo: exige o vínculo próprio do item 4, declarado com TOTP. (Decisão do T7-W a confirmar pelo Sênior.)
6. **`write_enabled` e recoleta (M13):** o interruptor só pode ser ligado se a **gravação estiver ligada** **ou** a **recoleta obrigatória ao encerrar** estiver configurada: sessão de escrita sem rastro de conteúdo **e** sem recoleta não é aceita. `terminal.write_session_closed` (outbox) aciona a recoleta.
7. **Duração (L7):** `max_seconds` = mínimo entre 4 h e a validade restante dos **dois** grants (`terminal.open` e `change.apply`).
8. **Prova E2E** contra o laboratório (E3) com as duas travas independentes e cada ingrediente removido ⇒ recusa, antes de qualquer aceite.
9. T1 (T-05 reativada), S7-4/S7-16/S7-19 originais, a tela de escrita (T9-W) e o `TerminalAuthorization` `mode = WRITE` (T8-W) voltam ao escopo **só nesse passo**.

### Dependências e riscos

Depende de T1 (revisão), **T0 (protocolo)**, 01R-T5, 03-T5/T6/T9/T10, 02-T13/T16, e da **aprovação do transporte WebSocket** (Pergunta 4; a feature `ws` do axum segue **pendente do relatório P-01**, DEC-131): o relé e as regras são escritos sobre uma interface de quadros (`recv`/`send` de binário e texto com limite) e o adaptador de transporte (axum `ws` ou próprio) é o último passo. Riscos: (a) relé em memória exige afinidade de processo (Pergunta 13); (b) a revalidação a cada 10 s dá o **limite de projeto** da revogação, não uma medição; (c) o proxy do cliente pode quebrar `Upgrade`/subprotocolo e esconde o endereço de origem do teto por-origem (prova em E4); (d) leitura declarada pelo administrador: o SERVER não verifica o privilégio no equipamento (H1; a mitigação é a declaração auditada, a disjunção e a recusa no AGENT); (e) o gatilho em `assets` e o em `asset_credentials` tocam tabelas de outra onda; (f) a gravação ocupa o banco (64 MiB × sessões): dimensionamento não medido.

### Migrações

SERVER `0450` (implementação), `0451` (correção da revisão), `0452` (gravação); `0453–0457` reservadas ao T7-W (vazias na v1); `0458–0459` livres. Sem migração do AGENT neste arquivo (ver T8).
