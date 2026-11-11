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

## Implementação, provado, não provado e dívidas (trilha TSV, 11/11/2026)

Estado: **v1 SOMENTE LEITURA implementada no SERVER** contra PostgreSQL descartável e **AGENT simulado** (o AGENT real continua anunciando a 1.4: tudo passa pelo mesmo `AgentLinks::handle_agent_frame` que o laço gRPC chama). A revisão do Sênior (obrigatória) **ainda não foi feita**. Nada alcança equipamento ou rede. Slot de build `p2b`. O T7-W (escrita) **não** foi tocado.

### O que entrou (arquivos)

| Arquivo | O que é |
|---|---|
| `migrations/0450_terminal.sql` | `terminal_settings`, `terminal_read_credentials` (+ gatilhos de DISJUNÇÃO nas duas tabelas, DEFINER, fail-closed), `terminal_sessions` (`CHECK (mode='read')`, `terminal_sessions_guard`), `terminal_tickets` (só SHA-256, 60 s), `terminal_session_events` (append-only), `terminal_authorizations` (a **linha imutável** que o assinador assina, H5), rotinas `terminal_facts`, `terminal_session_create` (travas e limites), `terminal_ticket_consume`, `terminal_session_check` (revalidação única), `terminal_authorization_prepare`, `terminal_session_transition`, `terminal_session_activity`, `terminal_close_orphans`, `terminal_purge`, `terminal_public_url`, gatilho `assets_terminal_telnet_off`, política de auditoria do dono e política de leitura da URL pública para o dono (sem sessão). Todas `SECURITY DEFINER`, `search_path` fixo, `REVOKE ... FROM PUBLIC`, `PTA20` (exceto resgate de ticket e supervisor do boot, que não têm organização no contexto por natureza). |
| `migrations/0452_terminal_recording.sql` | `terminal_recording_chunks` (runtime só lê; sem `UPDATE`/`DELETE`), `terminal_recording_append` (índice exatamente o próximo, nada depois do final, teto de 64 MiB), `terminal_recording_purge` (30 d, item a item). A `0451` ficou **livre** para a correção da revisão. |
| `src/terminal.rs` | domínio sem banco e sem transporte: `CloseReason` (28), `Limits`, `AgentLinks`/`AgentLink`/`SessionHandle` (registro dos fluxos, fila própria + bomba com reserva de 16 vagas), `handle_agent_frame` (**não é `async`**), `serve_browser` (hello, ticket, `opening`, autorização, abertura no AGENT, relé com crédito por `ack`, `slow_consumer`, tetos, relógios, revalidação que falha fechada, gravação), `origin_allowed` (URL interpretada), `UnauthGate` (64/8), `Payload` (zeroizado, `Debug` redigido), trait `SessionStore`. |
| `src/terminal_api.rs` | REST (10 operações; o WebSocket é o 11º do OpenAPI), `PgStore` (o `SessionStore` real: assina a linha que a rotina devolveu, H5), `close_orphans`, `purge`, `TerminalState` (limites, teto, chave de gravação, registro). |
| `src/terminal_recording.rs` | HKDF-SHA256 (`organização ‖ sessão`) + AES-256-GCM (`ring`), nonce = índice do pedaço, AAD = (organização, sessão, índice, final), `RecordingWriter` (puro), NDJSON do download. |
| `src/terminal_ws.rs` | o portão ANTES do aperto (`gate`: teto, `Origin`, versão 13, subprotocolo) e a rota; a camada de WebSocket real está **atrás da feature `terminal-ws` (desligada, não compilada aqui)**. |
| Edições compartilhadas (aditivas) | `lib.rs`; `http.rs` (campo `terminal`, `with_terminal`, 2 `nest`); `authorization.rs` (4 capacidades em `catalog!` + `role_rule`); `roles.rs` (rótulos); `service_routes.rs` (11 linhas `Denied`); `audit_read.rs` (9 chaves de `details`); `agents.rs` (**só**: registro do fluxo + o braço dos quadros de terminal, sem `.await`); `write_authorizations.rs` (`sign`/`key_id` do `WriteSigner`); `credential_profiles.rs` (409 `credential_not_disjoint` no vínculo de coleta); `Cargo.toml` (feature vazia `terminal-ws`); `protocol/admin.openapi.yaml` (11 operações, todas `x-service-access: denied`); `tools/openapi_lint.py` (exceção do WebSocket: sem bearer e sucesso `101`; `UPGRADE`); `tests/authorization_matrix.rs` (linhas) e `tests/fixtures/migrations.sha256` (0450 e 0452); `crates/api-client` (11 linhas de `OPERATIONS`, modelos `Terminal*`, `api/terminal.rs`). `main.rs` **não** foi editado. |
| Testes | `tests/terminal.rs` (banco, 32 testes), `tests/terminal_relay.rs` (sem banco, 17), `tests/terminal_recording.rs` (banco, 6), `tests/terminal_ws.rs` (banco, 1), `tests/terminal_support/mod.rs` (fixture). Mais 5 testes unitários em `terminal.rs` e 4 em `terminal_recording.rs`. |

### Afastamentos e escolhas que o Sênior/Gerente devem ver

1. **Limites de sessões VIVAS contados de novo no resgate do ticket** (`terminal_ticket_consume`, mesma trava da organização): uma pessoa pode ter até 5 tickets `pending`, e é o resgate que abre a sessão; contar só no pedido deixaria passar de 3. Excedido, a sessão vai a `refused/agent_busy` (auditada) e o navegador recebe `end agent_busy`.
2. **`terminal_authorization_prepare` trava o grant (`FOR SHARE`)** antes de revalidar: uma revogação em curso (que segura a linha) faz a emissão ESPERAR e então vê a revogação (prova determinística com transação aberta). O rele **revalida de novo** ao receber o `ok` do AGENT, antes do `Active`.
3. **Código novo** `409 terminal_host_key_unapproved` (pedido SSH sem chave de host aprovada no ativo; o `terminal_session_check` encerra com `host_key_unapproved` se a última chave aprovada for revogada): o contrato lista o encerramento por chave de host revogada mas não dizia o código do pedido. Pedido sem isso criaria uma sessão que a primeira revalidação mataria.
4. **A chave de assinatura do terminal é a do `WriteSigner`** (a do pacote). Sem `AppState::with_write_signer` ligado o pedido responde `503 terminal_unavailable` e **nenhuma linha nasce** (falha fechada). Hoje `main.rs` ainda não liga o `WriteSigner` (04-T7 também depende disso).
5. **`TARANTULA_RECORDING_KEY` é lida em `AppState::new`** (`TerminalState::default`), para não depender de `main.rs`. Ausente: a gravação não liga (`503 recording_unavailable`).
6. **Teto por endereço (8)**: o endereço da conexão só existe se o servidor HTTP for montado com `into_make_service_with_connect_info::<SocketAddr>()` (`main.rs`: `axum::serve(listener, router(http_state))` hoje não o faz). Sem isso vale **só o teto global (64)**, que é o que protege atrás de proxy.
7. **`POST .../close` exige `Idempotency-Key`** (o lint IDEM-01 exige em toda mutação autenticada) e usa o mecanismo de repetição; o efeito já era idempotente (`202`/`200`).
8. **PUT de credenciais de leitura**: a revisão (`If-Match`) é o instante da última declaração em microssegundos (1 se vazia); trocar a lista é nova declaração (autor, instante e TOTP novos). Limpar a lista também exige TOTP.
9. **WebSocket no OpenAPI** (`GET /terminal/ws`): precisou de uma exceção mínima em `tools/openapi_lint.py` (SEC-01 e RES-01: sem bearer e sucesso `101`), **só** para esse caminho; o auto-teste do lint segue válido. No `api-client`, `connect_terminal_web_socket` não fala WebSocket: devolve a URL (`wss://…`) e o subprotocolo.
10. **`credential_profiles.rs` e `asset_credentials`**: o gatilho em `asset_credentials` é `SECURITY DEFINER` com contexto global (a decisão não depende do que o chamador enxerga); `credential_profiles.rs` só ganhou a tradução do erro para `409 credential_not_disjoint`. Quem mais escreve `asset_credentials` (vínculo, troca de prioridade, desvínculo e a purga em cascata do ativo) foi conferido: o gatilho dispara só em `INSERT` e `UPDATE OF organization_id, asset_id, credential_id`.
11. **Gatilho em `assets`** (`AFTER UPDATE OF management_ip`, com `deleted_at IS NULL`): desliga `asset_transport_policy.telnet_enabled` (revisão +1). Vale também para a coleta Telnet (é o que o contrato pede).

### Ligações que ficam para o Gerente (`main.rs`; eu não o editei)

1. `AppState::with_write_signer(...)` com a chave de pacote (sem isso o terminal responde `503 terminal_unavailable`).
2. `terminal_api::close_orphans(&pool)` ao subir (sessões `connecting`/`active` → `closed/server_restart`) e `terminal_api::purge(&pool)` agendada (tickets 24 h, sessões 365 d, gravações 30 d).
3. `axum::serve(listener, router(state).into_make_service_with_connect_info::<SocketAddr>())` para o teto por endereço.
4. Desligamento: `terminal::links().close_all(CloseReason::ServerShutdown)` antes de parar.
5. Feature `terminal-ws` + `axum` com `features = ["ws"]` **depois** da aprovação do relatório P-01 abaixo.
6. O preenchimento de `OperationPackageBody.terminal_read_credentials` (campo 24) e a **entrega** dessas credenciais ao cofre do AGENT (`issue_credential_delivery` só entrega perfil ligado por `asset_credentials`; um perfil só de terminal responde `not_linked`): **não feito** (fora da lista desta tarefa; mexe em `operation_package.rs` e numa rotina refeita em 0130/0140). É condição para o terminal funcionar com um AGENT real (T8).

### Relatório de dependência P-01 (WebSocket do `axum`) — PENDENTE de aprovação

| Item | Valor |
|---|---|
| Pedido | feature `ws` do `axum` 0.8.9 (a mesma versão já fixada), para `terminal_ws.rs` (cfg `terminal-ws`) |
| O que a feature liga (lido do `Cargo.toml` do `axum-0.8.9` no registro local) | `ws = ["dep:hyper", "tokio", "dep:tokio-tungstenite", "dep:sha1", "dep:base64"]`; `tokio-tungstenite = "0.29.0"` opcional; licença do `axum`: MIT |
| Árvore nova no `Cargo.lock` | `tokio-tungstenite` 0.29.0 e `tungstenite` 0.29.x (e as que ela traz e o lockfile ainda não tem, entre elas `utf-8`); `sha1` e `base64` já existem no lockfile (versões a conferir com o `cargo tree`). **Não foi possível gerar o `cargo tree` aqui**: `tungstenite` não está no registro local e a regra é `--offline`. O conteúdo exato da árvore e as licenças de `tungstenite` (que a documentação publica como MIT OR Apache-2.0) **não foram verificados por mim**. |
| Compressão | `tungstenite` não implementa `permessage-deflate`: o contrato (sem extensões) vale; `max_frame_size`/`max_message_size` são aplicados em `terminal_ws.rs` (8 KiB / 16 KiB) |
| Como entra | Gerente aprova; `axum = { version = "=0.8.9", features = ["ws"] }` e `terminal-ws = []` ligada por padrão do binário (ou a feature passa a `["axum/ws"]`); o adaptador `pump` de `terminal_ws.rs` foi escrito contra o código-fonte do `axum` 0.8.9 (`WebSocket::recv/send`, `Message`, `WebSocketUpgrade::protocols/max_frame_size/max_message_size/on_upgrade`) e **nunca foi compilado**: espere ajustar nomes ao compilar. |
| Alternativa (B do índice) | RFC 6455 mínima própria sobre `hyper`: não escolhida (mais um parser de entrada não confiável) |

### Execução

Comandos com `CARGO_TARGET_DIR=C:/tarantula-target-p2b`, 11/11/2026, banco descartável do `verificar.py`:

- `cargo clippy --offline --workspace --all-targets -- -D warnings`: limpo. `cargo fmt --all`: limpo.
- `python -X utf8 tools/verificar.py run --suites server/terminal,server/terminal_ws,server/terminal_recording,server/terminal_relay`: **passou 56, falhou 0, ignorado 0** (terminal 32, relay 17, recording 6, ws 1).
- `python -X utf8 Tarantula-SERVER/tools/openapi_lint.py`: **0 violações** (264 operações, 21 regras). `cargo test -p tarantula-api-client --test coverage`: 6 passaram.
- **Medição H3** (`thirty_two_sessions_at_the_output_ceiling_…`, saída do teste): latência do reconhecimento de heartbeat no mesmo canal, p99 **93,2 µs sem terminal** e **2,58 ms com 32 sessões** inundando o laço e navegadores lentos; o limite do teste é `max(50 × base, 100 ms)`. Máquina de desenvolvimento (Windows 11), uma execução: **não é capacidade medida** (DEC-015).

(Os resultados de `--afetados` e das mutações estão na subseção seguinte.)

### Provas, por invariante

S7-1 `a_ticket_is_redeemed_once_and_stays_redeemed` (duas conexões concorrentes: uma vence; depois `used`; `unknown`), `a_ticket_expires_in_sixty_seconds`, `the_ticket_is_shown_once_…` (só o hash; repetição sem ticket; duração ≤ grant), `a_ticket_of_a_web_session_that_was_revoked_opens_nothing`. S7-2/S7-21 `the_gate_before_the_handshake_…` (ausente/`null`/esquema/porta/host/caminho/credencial/URL pública ausente recusam; `https://x:443`, `HTTPS://X` abrem; teto 8 e 64 com o 8º/64º passando; conexão que falha o portão não ocupa lugar) e os unitários de `origin_allowed`. S7-3/S7-18 `the_check_…` (grant revogado **e** janela vencida, usuário, vínculo, organização, sessão web, ativo excluído/fora de status, AGENT que deixa de servir, credencial desvinculada, chave de host revogada, Telnet desligado, inatividade, duração; cada um com o controle "sem isso segue") e `each_loss_of_authority_ends_a_live_session_…` (7 motivos pelo rele de ponta a ponta, ≤ intervalo, AGENT avisado, estado `closed` com o código), `a_revocation_in_progress_wins_over_the_opening_…` (corrida determinística). S7-4/H1 `the_read_credential_is_declared_with_a_totp_code_…` (sem código, errado, reutilizado, 5 errados ⇒ 429 e depois o código certo, revisão antiga ⇒ 412, declaração gravada e auditada), `the_two_lists_of_credentials_never_share_a_profile_in_any_layer` (API nos dois sentidos, SQL nas duas tabelas pelo runtime e pelo dono, perfil SNMP recusado), `the_state_machine_…` (`CHECK (mode='read')` recusa o dono; runtime sem `INSERT`/`UPDATE`). S7-5/S7-23 `a_terminal_never_opens_without_a_live_agent_that_speaks_it` (offline, minor 4 ⇒ nenhuma linha de sessão nem de ticket, minor 5 abre). S7-6 `the_nth_session_…`, `the_ceiling_per_organization_…` (usuário 3, `pending` 5, ativo 2, organização 20, 10/min; o N-ésimo abre e o N+1º não), `the_requests_are_counted_under_the_lock_…` (transação aberta segurando a trava: nenhum dos dois pedidos termina; ao soltar, exatamente um passa), `the_limit_of_live_sessions_is_counted_again_when_a_ticket_is_redeemed`. S7-7 `nothing_crosses_…` (sessão, organização, época e outro AGENT ignorados e contados; o certo entrega; minor 4 é violação; época nova substitui). S7-9/S7-22 `only_the_ack_gives_credit_back_…`, `an_ack_that_is_zero_…` (0, > enviado, > janela, soma > enviado, > 50/s; 50/s passa), `a_full_window_without_any_ack_…` (`slow_consumer`; um `ack` evita). S7-10 `the_first_frame_is_a_small_text_hello_…`, `the_flow_that_ends_…`. S7-11 `idleness_duration_…` (só a entrada renova; saída não; aviso; duração; sinal de vida a cada 100 ms no teste). S7-12 `a_recorded_session_is_read_by_an_administrator_…`, `a_tampered_recording_is_never_presented_as_complete` (byte trocado, pedaço removido do meio, pedaços trocados, final removido, chave de outra instalação: erro ou `complete:false`, nunca `true`), `the_database_keeps_the_chunks_immutable_…`, `a_recording_stops_at_64_mib_in_the_database_too`, `a_recorded_session_keeps_only_the_output_sealed_…` (sem as teclas; subchave de outra sessão não abre; falha de gravação e teto ⇒ `recording_failed`/`recording_limit`). S7-13 `a_session_runs_end_to_end_…` (ordem `created → opened → closed` na auditoria, abertura antes do primeiro byte, contagens 13/20), `at_boot_every_session_…` (`server_restart`, `pending` fica). S7-14 `the_state_machine_…` (cada transição proibida por SQL direto e pelo dono, final imutável, sem `DELETE`/`TRUNCATE`). S7-15 `telnet_needs_the_three_switches_…` (cada chave sozinha recusa; sem fallback SSH→Telnet), `changing_the_management_address_…`. S7-8 `keystrokes_and_output_are_nowhere_in_the_schema_…` (varredura de **todas** as tabelas do esquema; o controle acha o motivo plantado) e `a_payload_never_prints_its_bytes`. S7-19 `a_session_runs_end_to_end_…` (verificador independente com o rótulo escrito no teste: aceita o do terminal; recusa o do pacote, um corpo íntegro assinado com o rótulo do pacote e 1 byte alterado). S7-20/H3 `an_agent_that_overruns_its_credit_…` (excesso ⇒ `protocol_error` só daquela sessão; a outra segue), `thirty_two_sessions_…` (medição acima), `the_terminal_never_takes_the_whole_shared_channel_…` (a reserva de 16 vagas; o empilhamento atrás de um canal parado é limitado e a sessão paga com `input_limit`), `the_terminal_arm_of_the_grpc_loop_never_waits` (guarda de fonte do braço de `agents.rs`, com controle). S7-24 as 11 linhas `Denied` em `service_routes.rs` (o teste de contrato OpenAPI↔tabela e os gerados de `service_accounts.rs` as cobrem). S7-9 saída/entrada: `the_output_has_a_ceiling_…`, `the_input_is_limited_…`. Matriz: `authorization_matrix.rs` ganhou `ListTerminalSessions` e `GetTerminalSettings` (4 papéis × 6 condições) e as outras duas capacidades estão em `COVERED_ELSEWHERE` com o teste que as exerce; o total de capacidades vem de `Capability::ALL` (não escrito à mão).

### `--afetados` e mutações

**`python -X utf8 tools/verificar.py run --afetados`** (11/11/2026; `http.rs`/`lib.rs` são infraestrutura: o conjunto afetado é praticamente todo o SERVER, o AGENT e o `api-client`; 1265 s): **passou 1749, falhou 3, ignorado 2, puladas 5 (laboratório de personas ausente, volume pequeno e fuso do `schedule_e2e`)**. As 3 falhas eram minhas e foram corrigidas e reexecutadas: (a) `parse_msg` aceitava um membro extra em `close`/`ping` (o `deny_unknown_fields` do serde não vale para variante sem campo): agora a contagem de membros é conferida; (b) um teste unitário do teto soltava o lugar que acabara de tomar; (c) `tests/contract.rs` exige `401` de toda operação sem bearer e a do WebSocket é pública por desenho (ticket no primeiro quadro): entrou na mesma exceção do login (qualquer resposta que não seja "rota inexistente"). Depois, `server/lib`, `contract`, `terminal`, `terminal_relay`, `terminal_recording`, `terminal_ws` e as suítes da lista de arquivos tocados (matriz, contrato de acesso de serviço, contas de serviço, checksums, perfis de credencial, ciclo de vida de ativo, auditoria, papéis, RLS) rodaram de novo: ver "Execução final" abaixo.

**Mutações (8; quebrar, ver falhar, restaurar, conferir por hash; script que imprime `restored: True` com o SHA-256):**

| # | Mutação | Onde | Teste que falhou |
|---|---|---|---|
| 1 | `Origin` comparado como texto (`origin == public_url`) | `terminal.rs` (`origin_allowed`) | `terminal::tests::the_origin_is_compared_as_a_url_not_as_text` e `tests/terminal_ws.rs::the_gate_before_the_handshake_…` (`https://x:443` deixa de abrir) |
| 2 | uso único do ticket: a conferência `used_at IS NOT NULL` removida da rotina | `0450` (`terminal_ticket_consume`) | `a_ticket_is_redeemed_once_and_stays_redeemed` (a segunda camada, o gatilho `terminal_tickets_guard`, impede o segundo uso e a rotina falha: o teste vê `StoreError` em vez de `Rejected("used")`; as duas camadas existem e a quebra de uma só já derruba o teste) |
| 3 | `terminal_session_check` sem a validade do grant (`valid_until > agora`) | `0450` | `the_check_lets_a_healthy_session_go_on_and_ends_it_by_each_loss_of_authority` ("a grant whose window ended covers nothing") |
| 4 | disjunção (lado do terminal) removida: o gatilho de `terminal_read_credentials` deixa de olhar `asset_credentials` | `0450` | `the_two_lists_of_credentials_never_share_a_profile_in_any_layer` (a API aceita a declaração; o SQL também) |
| 5 | o braço dos quadros de terminal do laço gRPC ganha um `.await` (o equivalente real do `send().await` do contrato, que numa função síncrona não é possível escrever) | `agents.rs` | `the_terminal_arm_of_the_grpc_loop_never_waits` |
| 6 | rótulo de domínio do terminal igual ao do pacote | `crates/contracts/src/terminal.rs` | `a_session_runs_end_to_end_and_the_signed_authorization_is_what_the_agent_can_verify` ("an independent verifier accepts it": o verificador do teste tem o rótulo escrito à mão) |
| 7 | limites contados sem a trava da organização | `0450` (`terminal_session_create`) | `the_requests_are_counted_under_the_lock_of_the_organization_not_on_luck` (os dois pedidos terminam enquanto a transação segura a trava) |
| 8 | subchave da gravação sem a sessão no `info` do HKDF | `terminal_recording.rs` | **sobreviveu na primeira rodada**: a AAD também leva a sessão, então os testes de "chave de outra sessão não abre" passavam com a camada da subchave quebrada (redundância entre camadas, LIÇÕES 14). Virou teste novo (keystream do mesmo texto no mesmo índice difere entre sessões e entre organizações; controle: igual para o mesmo par) e **morreu** na segunda rodada: `a_chunk_opens_only_with_its_own_key_index_and_final_mark` |

**Não mutados (limite de 8):** o teto de crédito do AGENT em `handle_agent_frame` (coberto por `an_agent_that_overruns_its_credit_ends_only_its_own_session`), a AAD isolada, o gatilho de `assets` e o `FOR SHARE` do grant em `terminal_authorization_prepare` (coberto por `a_revocation_in_progress_wins_over_the_opening_…`, que **não** foi mutado). O Sênior pode pedir mais.

**Execução final** (11/11/2026, depois das correções acima e da última mutação): `python -X utf8 tools/verificar.py run --suites server/lib,server/contract,server/terminal,server/terminal_relay,server/terminal_recording,server/terminal_ws,server/authorization_matrix,server/service_access_contract,server/service_accounts,server/migrations_checksums,server/credential_profiles,server/assets_lifecycle,server/audit_read,server/roles,server/rls` ⇒ **VERDE COM RESSALVAS, passou 449, falhou 0, ignorado 0**, 1 pulada (`server/lib`: `TARANTULA_TEST_SMALL_VOLUME` não definida; não é desta tarefa); `fmt` e `clippy -D warnings` do workspace ok. Banco: PostgreSQL descartável do `verificar.py`, dono sem BYPASSRLS, `TARANTULA_TEST_REQUIRE_DB=1` (o script o injeta). **Não executado:** `--completo` (é da onda), o laboratório de personas (`TARANTULA_LAB_SIM_RUNTIME` ausente: nada aqui o usa) e o AGENT contra o terminal (o AGENT é o T8).

### Não provado, impedido e dívidas

**Impedido:** o adaptador de WebSocket real (`terminal_ws.rs`, cfg `terminal-ws`) **não foi compilado nem exercitado**: depende da feature `ws` do `axum` (crate `tungstenite` fora do lockfile, sem P-01 aprovado). O `Origin`, o teto, a versão e o subprotocolo estão provados no portão (que roda antes do aperto e é o mesmo código nas duas compilações); o que **não** está provado é o aperto em si, o `max_frame_size`/`max_message_size` de 8/16 KiB no transporte, a ausência de extensão negociada e o `pump` (quadros do socket → canais). Prova do WebSocket real (inclusive o proxy reverso do cliente com `Upgrade` e `Sec-WebSocket-Protocol`, hipótese do T1) fica para quando a feature entrar (E4/OND-07).

**Não executado:**
1. Laço gRPC **real** com 32 sessões: a medição H3 usa um laço com a **mesma estrutura** do de `agents.rs` (chama `handle_agent_frame` e responde no canal de saída compartilhado com `.await`), e a guarda de fonte prova que o braço do terminal de `agents.rs` não tem `.await`; mas não há teste do SERVER com TLS mútuo e AGENT real nesta tarefa (a infraestrutura de certificados é a dos testes e2e do AGENT). A mutação `send().await` do contrato não é literalmente possível (a função é síncrona): o equivalente provado é a mutação do braço (abaixo).
2. Limite **por AGENT (32)** ponta a ponta (exigiria 2 organizações compartilhando um AGENT e 11 pessoas): a contagem existe nos dois pontos (pedido e resgate), mas só a organização (20), o usuário (3), o ativo (2), `pending` (5) e o ritmo (10/min) têm teste que recusa o N+1º.
3. `recording_limit` de 64 MiB **pelo relé**: provado o teto no escritor (`recording_cap` baixo ⇒ `recording_limit`) e no banco (2047 pedaços + o que cabe), não 64 MiB reais de saída por uma sessão.
4. `terminal_purge`/`terminal_recording_purge`: escritas, **sem teste** (a retenção e o agendamento são do Gerente; a regra "item a item" vem de LIÇÕES 8 e está no SQL).
5. A latência de revogação de **10 s** é limite de projeto (a revalidação roda a cada 10 s); os testes usam 100 ms. Não medida sob carga (DEC-015).
6. Retomada de `idle_warning` de 60 s com a janela real, `keepalive` de 15 s e `slow_consumer` de 30 s foram provados com tempos curtos injetados (`Limits`), nunca com os valores reais.
7. O PHP (T9) e a tela não foram tocados; o `TerminalRecordingController` que repassa o fluxo sem acumular é do T9 (a prova de memória com 64 MiB também).
8. Sem teste do caminho `terminal-availability` para o Administrador global sem vínculo além da matriz; sem teste de concorrência do gatilho em `assets` com um `UPDATE` de endereço simultâneo ao pedido.

**CSP da WEB (H7), estado de hoje:** `SecurityHeaders.php` envia só `frame-ancestors 'none'` (lido, não editado). Isso **não** satisfaz a "CSP estrita" que o contrato exige como gate do T7-W (`script-src` sem `unsafe-inline`/`unsafe-eval`, `connect-src` à mesma origem). Para a **v1 somente leitura** o contrato não a exige; quando a CSP for completada ela precisa de `connect-src 'self'` para o WebSocket (T9).

**Dívidas e perguntas ao Gerente:**
- `main.rs` (ligações acima) e o preenchimento do pacote/entrega de credencial de leitura (item 6 das ligações): sem eles um AGENT real não abre sessão.
- Decidir o código `terminal_host_key_unapproved` (afastamento 3) e se o resgate com limite excedido deve mesmo ir a `refused/agent_busy` (afastamento 1).
- Quem agenda `close_orphans` no boot e a purga (sem isso as sessões ficam `connecting/active` após reinício e os tickets de 24 h não somem).
- `AppState` lê `TARANTULA_RECORDING_KEY` a cada `AppState::new`; se o Gerente preferir carregá-la em `main.rs` (com a verificação de independência das outras chaves, como as demais), `TerminalState` já aceita `recording_key` injetada.
- O `Payload` zera os bytes ao cair, mas o quadro protobuf (`TerminalData.data`) não é zerado; é um limite declarado da biblioteca.
- O gatilho `assets_terminal_telnet_off` desliga o Telnet do ativo **sem linha de auditoria** (o sistema não tem política de inserção em `audit_events` para isso); o administrador vê o interruptor desligado, não o motivo.
- A auditoria de rejeição de ticket é uma linha por organização, motivo e minuto; o ticket desconhecido (sem organização) e o `Origin` recusado **não** deixam linha (só o portão HTTP responde); contadores em memória não foram feitos.
