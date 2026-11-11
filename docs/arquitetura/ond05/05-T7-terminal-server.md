> Parte do [CONTRATO-OND-05](../CONTRATO-OND-05.md) (índice, matriz de permissões, regras transversais e perguntas abertas). Um arquivo por tarefa: trilhas paralelas editam arquivos diferentes. **Rascunho (05-T1). Revisão do Sênior obrigatória (terminal é o item de maior risco do produto), em conjunto com T8 e T9.**

## Terminal no SERVER (05-T7)

Fontes: [05-T1](05-T1-modelo-de-ameaca-terminal.md) (ameaças T-01…T-23; cada invariante abaixo responde a uma), DEC-020/021/022/026/035/036/038/071/074/105/118/124/126 #4/128, P-50 (provisório), CONTRATO-OND-04 regra 1 e [04-T5](../ond04/04-T5-mudancas.md)/[04-T7](../ond04/04-T7-autorizacoes-escrita.md) (travas da escrita, `reauth_throttles`, `WriteSigner`), 03-T5 (chaves de host), 03-T6 (Telnet), 03-T9/T10 (credenciais), 02-T13 (pacote e chave de assinatura), 02-T16 (presença do AGENT), ARQUITETURA ("Terminal, descoberta e topologia"). Código novo: `Tarantula-SERVER/src/terminal.rs` (domínio, estados, revalidação), `terminal_api.rs` (REST), `terminal_ws.rs` (WebSocket e relé), `terminal_recording.rs`, migrações `0450_terminal.sql` e `0452_terminal_recording.sql` (a `0451` é a correção da revisão), `tests/terminal.rs`, `tests/terminal_ws.rs`, `tests/terminal_recording.rs`. Fonte de verdade do que o código já tem: `agents.rs` (o fluxo do AGENT tem um canal de saída por sessão), `authorization.rs:435` (`Target::Asset`), `authorization.rs:262` (`role_rule`: `TerminalOpen` e `ChangeApply` já são `NeedsGrant` para Operador e Administrador da organização), `instance.rs:42` (`public_url`), `http.rs`/`axum 0.8.9` (**sem** a feature `ws`; sem `tungstenite` no lockfile).

### O que é

Uma **sessão de terminal** liga uma pessoa (navegador) a um ativo (equipamento) por um **AGENT que já tem fluxo aberto com o SERVER**. O SERVER é a autoridade: emite o ticket, aceita o WebSocket, decide e **recalcula** a autorização, assina a `TerminalAuthorization` que o AGENT confere, faz o relé de bytes com janelas de crédito, aplica limites, audita e (opcional) grava a **saída** cifrada. O AGENT abre o SSH/Telnet para o equipamento (T8). O PHP só repassa o pedido do ticket (regra transversal 12); **nunca** vê o WebSocket.

### Princípios

- **Sessão online, sem fila e sem retomada.** AGENT sem fluxo vivo ⇒ `409 terminal_agent_offline` e nenhuma linha de ticket; sessão cujo fluxo do AGENT cai ⇒ encerrada (`agent_lost`); o WebSocket cair encerra a sessão do equipamento (D-4 do T1).
- **Leitura e escrita são dois modos com barreiras diferentes**, não dois rótulos (T-04, T-05; seções abaixo).
- **Autorização recalculada, nunca em cache:** na criação, na abertura do WebSocket e a cada ≤ 10 s (provisório, escolha do contrato) por **uma** rotina de banco (`terminal_session_check`).
- **O SERVER guarda só o que a auditoria precisa**: metadados da sessão e contagens de bytes. Teclas e saída **não** são persistidas nem registradas; a única exceção é a gravação opcional (saída cifrada).
- **Falha fechada** (índice, regra 4): vocabulário, tamanho ou limite fora do contrato ⇒ recusa com código estável, auditada.

### Escrita no terminal e as duas travas (decisão de desenho; leitura obrigatória)

A regra 1 da OND-04 diz que escrever em equipamento exige **duas travas independentes**: o grant `change.apply` de quem confirma **e** uma `WriteAuthorization` assinada que o AGENT verifica; habilitar Telnet ou escrita offline não substitui nenhuma. A `WriteAuthorization` do 04-T7 amarra `change_id`, `model_sha256`, `action_digest` (os comandos renderizados), `expected_base_sha256`: ela foi desenhada para **ações tipadas e conhecidas de antemão**. Um terminal interativo **não pode** ter esse *digest*. As alternativas:

| | Alternativa | O que preserva | O que custa |
|---|---|---|---|
| **A (recomendada, adotada como provisória)** | O terminal de **escrita** exige o grant `change.apply` **e** uma **autorização assinada própria**, `TerminalAuthorization` (rótulo de domínio próprio; verificada pelo AGENT antes de abrir o canal), mais TOTP (P-42), motivo, interruptor da organização `write_enabled` **desligado por padrão**, credencial de **escrita**, e é **só online** | as duas travas continuam duas e independentes (grant no SERVER + assinatura conferida no AGENT); sem `offline_ok`; nada do que o terminal faz é mais fácil que `change.apply`; auditoria e (opcional) gravação | a sessão **não tem *digest* de comando**: um comando destrutivo digitado por quem tem as duas travas é residual aceito e rotulado (T1, "Fora do modelo" 4); mitigação: privilégio da credencial no equipamento, motivo, TOTP, prazo, gravação, auditoria, evento de recoleta |
| B | Terminal **somente leitura** na v1; escrita só pelo fluxo de mudança (T5/T7 da OND-04) | menor risco; nenhuma exceção à regra 1 | contraria P-50 (a recomendação do roadmap tem escrita) e a expectativa de DEC-074 ("terminal" para operador); depende do modo leitura ser imposto (credencial somente-leitura) |
| C | Escrita só com o grant `change.apply` (sem assinatura) | simples | **viola a regra 1**: uma só trava, decidida só no SERVER; descartada |
| D | O terminal de escrita cria uma `change` de T5 com `WriteAuthorization` "de sessão" | reaproveita máquina de estados e ciclo | T5/T7 são de ação tipada e idempotente; exigiria mudar `WriteAuthorizationBody` (código já integrado da OND-04) e o estado `uncertain` de uma sessão interativa é sempre verdadeiro; descartada para não reabrir a OND-04 |

**Relação com DEC-020/035/036/026:** o terminal de escrita **não** usa `offline_ok` nem os tetos de escrita offline (a autorização é de **início**, janela de 120 s, provisória; a sessão vive no máximo `max_seconds`, que nunca passa da validade restante do grant); não existe terminal com SERVER isolado. Tempo não comprovado no AGENT ⇒ **recusa imediata** `time_unproven` (não há fila para adiar). Expiração do pacote/credencial (DEC-026) ⇒ recusa. **Relação com o TOTP:** a confirmação de escrita do terminal consome o passo por `tarantula.consume_totp_step` e usa a trava `reauth_throttles` da OND-04 (regra 13); a exigência de TOTP segue `change_settings.totp_required` (P-42, ligado por padrão).

**Depois da sessão de escrita:** na transição para `closed`, o SERVER emite `terminal.write_session_closed` (outbox) e a sessão fica filtrável por `mode=write`; a tela do ativo mostra "sessão de escrita encerrada em ... por ..." como **possível origem** de mudança de configuração (a correlação é por tempo na leitura, nenhuma tabela de configuração é alterada). Uma recoleta continua exigindo `collection.run` de quem a pede ou a agenda existente.

### Modo leitura: credencial somente-leitura (Pergunta 1b)

Um terminal interativo não classifica comando por texto (ARQUITETURA). A barreira da leitura é o **privilégio da credencial no equipamento**: o administrador vincula ao ativo até **2 credenciais somente-leitura** (`terminal_read_credentials`, `credential.manage`, perfis de finalidade `asset` e tipo `ssh_password`, `ssh_key` ou `telnet_password`; o administrador é quem **declara** que o usuário do equipamento tem privilégio de leitura; o SERVER não consegue verificar isso). O modo **leitura** usa **só** essas; o modo **escrita** usa as credenciais normais do ativo (`asset_credentials`, prioridade 1…n, as mesmas da coleta). Sem credencial de leitura vinculada: `409 terminal_no_read_credential` (leitura indisponível); escrita continua possível com as duas travas. Essas credenciais entram no pacote (`terminal_read_credentials`, T7→`operation_package.rs`) para chegarem ao cofre do AGENT, e o AGENT recusa leitura com credencial de escrita (A8-6). Alternativas B/C da Pergunta 1b no índice.

### Estados da sessão

`pending` (criada, com ticket) → `connecting` (ticket consumido no WebSocket; autorização recalculada; `TerminalOpen` enviado ao AGENT) → `active` (AGENT confirmou o canal com o equipamento) → `closed`. Também: `pending → expired` (ticket não usado em 60 s), `connecting → refused` (o AGENT recusou ou falhou ao conectar), `connecting → closed` (usuário/revogação antes de abrir). Finais: `closed`, `refused`, `expired`. Proibido: voltar de estado, sair de final, passar de `pending` a `active`. Duas camadas: condição no `UPDATE` **e** gatilho (`terminal_sessions_guard`), com teste de cada transição proibida, inclusive por SQL direto e pelo dono do schema; `ended_at`, `close_reason`, contagens e `mode` não mudam depois do estado final.

**`close_reason`** (lista fechada; vocabulário também do quadro `TerminalClose`): `user_closed`, `idle_timeout`, `max_duration`, `grant_revoked`, `membership_revoked`, `user_suspended`, `organization_suspended`, `session_revoked` (sessão web), `asset_unavailable`, `admin_terminated`, `agent_lost`, `server_restart`, `server_shutdown`, `device_closed`, `device_unreachable`, `authentication_failed`, `host_key_unapproved`, `credential_unavailable`, `login_flow_missing`, `agent_busy`, `time_unproven`, `refused_scope`, `output_limit`, `input_limit`, `slow_consumer`, `recording_failed`, `recording_limit`, `protocol_error`. Código desconhecido recebido do AGENT ⇒ `protocol_error` (nunca texto livre do AGENT).

### Ticket e WebSocket (protocolo com o navegador)

1. **Pedido (`POST …/terminal-sessions`).** O SERVER recalcula: papel/vínculo/organização ativa, `terminal.open` (e, em escrita, `change.apply`) **no mesmo ativo**, interruptor, credencial, transporte (SSH padrão; Telnet só com as duas chaves de DEC-038 **e** `terminal_settings.telnet_enabled`), AGENT que serve o ativo (um só; senão `409 asset_not_served`/`asset_agent_ambiguous`) com fluxo vivo, ativo em `active` ou `maintenance`, limites, TOTP (escrita), motivo. Cria a sessão `pending` e o ticket: **256 bits aleatórios**, só o SHA-256 gravado, validade **60 s** pelo instante central (P-50/roadmap), preso a (sessão, usuário, sessão web, organização, ativo, modo). Devolve `{id, state, mode, transport, ticket, ticket_expires_at, ws_path: "/api/v1/terminal/ws", subprotocol: "tarantula.terminal.v1", idle_seconds, max_seconds, recording}`. **`Idempotency-Key` obrigatória; uma repetição devolve a sessão sem o ticket** (`ticket: null`), pois o segredo não é guardado: o cliente abre outra sessão com outra chave. Sessões `pending` não contam no limite de ativas, mas têm teto próprio.
2. **WebSocket (`GET /api/v1/terminal/ws`, fora de `/organizations/{o}/`).** Antes do aperto: `Origin` presente e **igual** a `instance.public_url` (esquema+host+porta); `public_url` ausente ⇒ recusa; `Sec-WebSocket-Version: 13`; subprotocolo `tarantula.terminal.v1` obrigatório. Nenhum cookie é lido. O primeiro quadro (texto, ≤ 1 KiB, em até **5 s**) é `{"t":"hello","ticket":"…"}`; o ticket é consumido por `UPDATE … SET used_at … WHERE used_at IS NULL AND expires_at > clock_timestamp() RETURNING` (atômico) e **fica consumido mesmo se a abertura falhar depois**. Em seguida o SERVER recalcula a autorização (rotina única), assina a `TerminalAuthorization`, envia `TerminalOpen` ao AGENT e espera `TerminalOpenResult` por até **15 s** (provisório). Falha ⇒ `refused` com o código.
3. **Dados.** Cliente→SERVER: binário = bytes de entrada (≤ 8 KiB por quadro); texto `{"t":"resize","cols":C,"rows":R}` (20–500 × 5–200), `{"t":"ping"}` (≤ 1/s), `{"t":"close"}`. SERVER→cliente: texto `{"t":"ready", …}` (modo, transporte, prazos, `recording`), binário = saída (≤ 16 KiB por quadro), `{"t":"notice","code":"idle_warning","seconds":60}`, `{"t":"end","code":"<close_reason>"}` seguido do fechamento do WebSocket. Quadro de tipo desconhecido, texto fora do esquema ou tamanho acima do limite ⇒ `protocol_error`.
4. **Sem retomada.** Fechado o WebSocket (por qualquer lado) a sessão termina e o AGENT fecha o equipamento; o ticket não reabre nada.

### Relé SERVER↔AGENT (mensagens aditivas do `agent_session.proto`)

Quadros do índice (numeração provisória). `ServerFrame`: `TerminalOpen`, `TerminalData`, `TerminalResize`, `TerminalClose`, `TerminalWindow`. `AgentFrame`: `TerminalOpenResult`, `TerminalData`, `TerminalClose`, `TerminalWindow`. Todos levam `session_id` (16 bytes); o SERVER só entrega um quadro do AGENT à sessão cujo (`session_id`, **época do fluxo do AGENT**, organização) coincide; senão ignora e conta (S7-7). `TerminalWindow{session_id, bytes}` concede **crédito** ao outro lado (janela inicial 256 KiB, provisória): o AGENT só envia saída enquanto houver crédito e o SERVER só o concede quando o navegador escoa (contrapressão ponta a ponta, S7-9). O relé fica em um **registro em memória** por (AGENT, época) em `agents.rs` (dono: T7); sem fila persistente.

**`TerminalOpen`** `{session_id, authorization (envelope assinado), cols, rows}`. **`TerminalAuthorizationBody`** (assinado; Ed25519 da chave que já assina o pacote, **rótulo de domínio próprio** `tarantula/terminal-authorization/signature/v1\0`, distinto do rótulo do pacote e do da `WriteAuthorization`; o AGENT verifica **antes** de decodificar qualquer campo):

| Campo | Conteúdo |
|---|---|
| `id` | 16 bytes aleatórios; **uso único** no AGENT |
| `session_id`, `organization_id`, `agent_instance_id`, `asset_id` | só vale para essa sessão, organização, AGENT e ativo |
| `user_id` | informativo (registro local do AGENT) |
| `mode` | `READ` \| `WRITE` |
| `transport`, `host`, `port` | `ssh` \| `telnet`; **endereço de gestão e porta decididos pelo SERVER** (porta = a do transporte do modelo, 22/23 por padrão; nunca do usuário) |
| `credential_id` | o perfil a usar (`READ` ⇒ um de `terminal_read_credentials`; `WRITE` ⇒ um de `asset_credentials`) |
| `idle_seconds`, `max_seconds` | tetos que o AGENT **também** aplica (relógio monotônico) |
| `issued_at`, `not_before`, `valid_until` | segundos Unix do SERVER; **janela de início** de 120 s (provisório): `valid_until − issued_at ≤ MAX_TERMINAL_START_SECONDS` |

### Limites (P-50 e escolhas do contrato; **todos provisórios**, não capacidade medida, DEC-015)

| Item | Valor | Origem |
|---|---|---|
| Validade do ticket | 60 s, uso único | roadmap 3.5 |
| Inatividade (**entrada** do usuário; saída não conta) | 10 min | P-50 |
| Duração máxima | 4 h, nunca acima da validade restante do grant | P-50; grant: DEC-118 (8 h padrão) |
| Sessões simultâneas por usuário (por organização) | 3 | P-50 |
| Por ativo / por AGENT / por organização | 2 / 32 / 20 | escolha do contrato |
| Sessões `pending` por usuário | 5 | escolha do contrato |
| Pedidos de ticket por usuário | 10 por minuto (`429`) | escolha do contrato |
| Quadro de entrada / entrada sustentada / rajada | 8 KiB / 64 KiB/s / 256 KiB | escolha do contrato |
| Quadro de saída / saída sustentada / rajada / total por sessão | 16 KiB / 1 MiB/s / 4 MiB / 256 MiB | escolha do contrato |
| Janela de crédito (cada sentido) | 256 KiB | escolha do contrato |
| Consumidor lento (sem escoar crédito) | 30 s ⇒ `slow_consumer` | escolha do contrato |
| Revalidação | a cada ≤ 10 s | escolha do contrato (**limite de projeto**, não medido) |
| Abrir WebSocket → `hello` / abrir no AGENT | 5 s / 15 s | escolha do contrato |
| Motivo | 10–500 caracteres, sem controle, varredura de segredos (`git_export::scan`) | escolha do contrato |

Reduzir é permitido por organização (`terminal_settings`: inatividade ≤ 10 min, duração ≤ 4 h); **ampliar não** (teto do código).

### Revalidação, revogação e encerramento

Rotina de banco **única** `terminal_session_check(session)` (`SECURITY DEFINER`, `search_path` fixo, `PTA20`) devolve `null` ou o `close_reason`: usuário suspenso, vínculo revogado ou organização suspensa/removida, sessão web revogada/expirada (15 min de inatividade e 8 h absolutas: política aprovada para prova, AGENTS.md, OND-01), `terminal.open` (e `change.apply` em escrita) já não cobrindo o ativo no instante, ativo fora de `active`/`maintenance` ou excluído, AGENT já não servindo o ativo, interruptor de escrita desligado **não encerra** sessão já aberta (decidido na abertura; desligar impede novas), inatividade/duração vencidas. O relé a chama a cada ≤ 10 s e a cada comando de controle; ao receber motivo, envia `TerminalClose` ao AGENT, `end` ao navegador e fecha, **sem esperar** o AGENT. **A organização suspensa encerra as sessões** (DEC-071 protege trabalho aceito com recibo; terminal é canal vivo: exceção declarada, Pergunta 11). Ao subir, `terminal_sessions_close_orphans` fecha toda sessão `connecting/active` com `server_restart` (auditado). Entrada do usuário renova a atividade da sessão web no máximo 1/min (Pergunta 16), nunca a saída.

### Gravação opcional (desligada por padrão)

`terminal_settings.recording_enabled` (administrador, TOTP ao ligar). Decidido por sessão **na abertura** (a mudança da política não altera sessão em curso, e a sessão gravada informa `recording: true` ao navegador, que exibe o aviso, W9-10). Grava **apenas a saída** (o que o equipamento imprimiu, inclusive o eco do que a pessoa digitou; **nunca** os bytes de entrada, para não guardar o que se digita em prompts sem eco). Cifra: AES-256-GCM (`ring`) em pedaços de 32 KiB, chave **dedicada** `TARANTULA_RECORDING_KEY` (64 hex, distinta das outras; ausente ⇒ gravação não pode ser ligada, `503 recording_unavailable`) derivada por HKDF-SHA256 com a **organização** como contexto; AAD = (organização, sessão, índice do pedaço, marca de "final"), de modo que troca, remoção ou reordenação falham; sem "final" a gravação é rotulada incompleta. Teto 64 MiB por sessão (provisório): ao atingir, **encerra** a sessão (`recording_limit`); falha de gravação encerra (`recording_failed`): organização que grava **não** tem sessão sem gravação. Leitura: `GET …/recording`, só `terminal_recording.read` (administrador), auditada, resposta `application/x-ndjson` com `Content-Disposition: attachment` e `X-Content-Type-Options: nosniff`; **sem reprodução na WEB** na v1. Retenção 30 d (Pergunta 14/17), purga item a item (um item ruim não para o lote, LIÇÕES 8). A gravação **não** é sanitizada: o equipamento pode imprimir segredo; por isso é restrita e cifrada.

### Dados (migração 0450; gravação em 0452)

`terminal_settings` (organização, `write_enabled` **false**, `telnet_enabled` **false**, `recording_enabled` **false**, `idle_seconds`, `max_seconds`, `revision`; ausência de linha = padrões), `terminal_read_credentials` (organização, ativo, perfil, prioridade; FK composta; gatilho: finalidade `asset`, tipo compatível, ≤ 2 por ativo, mesma organização), `terminal_sessions` (id, organização, ativo, usuário, sessão web, AGENT, `mode`, `transport`, `reason`, `state`, `close_reason`, `credential_id`, prazos, `bytes_in`/`bytes_out`, `recording`, `revision`, instantes por `clock_timestamp()`), `terminal_tickets` (SHA-256, sessão, `expires_at`, `used_at`; purga 24 h), `terminal_recordings` e `terminal_recording_chunks` (0452: runtime só `INSERT`; sem `UPDATE`/`DELETE` fora da rotina de purga). RLS `FORCE`, FKs compostas, `PTA20` em toda rotina; rotinas: `terminal_session_create`, `terminal_ticket_consume`, `terminal_session_check`, `terminal_session_transition`, `terminal_close_orphans`, `terminal_purge`. **Gatilho em `assets`** (Pergunta 15a): mudar `management_ip` de um ativo desliga `asset_transport_policy.telnet_enabled` dele (conservador também para a coleta Telnet; a migração e o gatilho são do T7 e o Sênior revisa por tocarem tabela de outra onda; conferir quem mais escreve nelas, LIÇÕES 12).

### API (sob `/api/v1/organizations/{o}/`, salvo indicação)

| Rota | Capacidade | Efeito |
|---|---|---|
| `POST assets/{a}/terminal-sessions` | `terminal.open` (grant cobrindo o ativo); em `mode: write` também `change.apply` (grant cobrindo o ativo) | corpo `{mode, reason, transport?, cols?, rows?, totp_code?}`; `Idempotency-Key`; `201` com o ticket (uma vez) |
| `GET assets/{a}/terminal-availability` | `asset.read` (qualquer membro) | só para a tela, **sem ticket e sem efeito**: `{agent_online, read: {available, reason?}, write: {available, reason?}, telnet_available}` calculado pelo SERVER **para quem pergunta** (grant, interruptor, credencial de leitura, AGENT vivo, elegibilidade do ativo); `reason` de lista fechada (`agent_offline`, `no_permission`, `no_read_credential`, `write_disabled`, `telnet_not_allowed`, `not_eligible`, `asset_not_served`). É informação, nunca autorização: a abertura recalcula tudo |
| `GET terminal-sessions`, `GET terminal-sessions/{id}` | `terminal_session.read` | cursor; filtros `state`, `asset`, `user` (só administrador), `mode`; detalhe sem bytes, sem credencial |
| `POST terminal-sessions/{id}/close` | dono (só vínculo) ou `terminal_session.terminate` | idempotente: `202` fechando, `200` já fechada |
| `GET terminal-sessions/{id}/recording` | `terminal_recording.read` | NDJSON decifrado; audita; `404` se não gravada |
| `GET|PUT terminal-settings` | `terminal_policy.manage` | `If-Match`; ligar `write_enabled`, `telnet_enabled` ou `recording_enabled` exige TOTP (trava `reauth_throttles`); desligar não; audita |
| `GET|PUT assets/{a}/terminal-credentials` | `credential.manage` | lista (≤ 2) de credenciais somente-leitura; `If-Match` |
| `GET /api/v1/terminal/ws` | ticket (sem cookie) | `Upgrade`; protocolo acima |

`401` → `404` → `403` → `400`. Códigos de Problem Details: `terminal_agent_offline`, `terminal_write_disabled`, `terminal_no_read_credential`, `terminal_telnet_not_allowed`, `asset_not_served`, `asset_agent_ambiguous`, `asset_not_terminal_eligible` (todos `409`), `terminal_limit_reached` (`429`, `Retry-After`, `scope`: `user\|asset\|agent\|organization\|tickets`), `reauthentication_failed` (`403`) e `reauthentication_locked` (`429`) (os da OND-04), `recording_unavailable` (`503`). Resposta sem permissão para o **modo** pedido é `403` genérico (sem dizer se o motivo é grant, interruptor ou papel).

### Matriz (T-04)

| Capacidade | Admin. global | Admin. org. | Operador | Leitor |
|---|---|---|---|---|
| `terminal.open` (leitura) | G | G | G | — |
| `terminal.open` + `change.apply` (escrita) | G+G | G+G | G+G | — |
| `terminal_session.read` | A* | A | P | — |
| `terminal_session.terminate` | A* | A | — (a própria: sempre) | — |
| `terminal_recording.read` | A* | A | — | — |
| `terminal_policy.manage` | A* | A | — | — |
| `credential.manage` (credencial de leitura) | A* | A | — | — |

Cada linha entra em `tests/authorization_matrix.rs` (4 papéis × própria, outra organização, suspensa, vínculo revogado, sem sessão, sessão revogada), mais IDOR: sessão da organização B por id ⇒ `404`.

### Auditoria (DEC-105: só ids, códigos e contagens; **nunca** teclas, saída, comando ou credencial)

`terminal.session_created` (`terminal_session_id`, `mode`, `transport`, `reason` após a varredura, `grant_id`, TOTP usado `yes/no`), `terminal.ticket_rejected` (agregado por minuto, motivo: `expired\|used\|unknown\|origin\|binding`; nunca o ticket), `terminal.session_opened`, `terminal.session_refused` (`close_reason`), `terminal.session_closed` (`close_reason`, `duration_seconds`, `bytes_in`, `bytes_out`), `terminal.session_terminated` (ator e alvo), `terminal.recording_read`, `terminal_settings.updated`, `terminal_read_credentials.updated`. Abertura é auditada **antes** de fluir dado; encerramento sempre (inclusive pelo supervisor). Chaves novas na lista fechada de `details` (`audit_read.rs:57`): `terminal_session_id`, `mode`, `transport`, `close_reason`, `bytes_in`, `bytes_out`, `duration_seconds`, `recording`, `limit_scope`.

### Eventos (outbox)

`terminal.session_opened`, `terminal.session_closed`, `terminal.write_session_closed` (ativo, sessão, instante; consumidor opcional: alerta/recoleta da OND-04), todos ≤ 64 KiB, idempotentes.

### Invariantes de segurança

- **S7-1 (T-02)** Ticket: 256 bits, só SHA-256 guardado, 60 s, uso único atômico, consumido mesmo se a abertura falhar, preso a sessão+usuário+sessão web+organização+ativo+modo, nunca em URL, no máximo 10 pedidos/min por usuário.
- **S7-2 (T-01)** `Origin` igual a `instance.public_url` antes do aperto; ausente/divergente/`public_url` vazia ⇒ recusa; subprotocolo obrigatório; nenhum cookie lido; autenticação só por ticket.
- **S7-3 (T-03)** Autorização recalculada na criação, na abertura e a cada ≤ 10 s pela rotina única; revogação encerra com código.
- **S7-4 (T-04/T-05)** Leitura só com credencial somente-leitura; escrita exige interruptor da organização, grant `change.apply` **no mesmo ativo**, TOTP (quando exigido), motivo e `TerminalAuthorization` assinada; nenhuma delas substitui a outra.
- **S7-5 (D-5)** Sem AGENT com fluxo vivo não há sessão nem ticket; fim do fluxo do AGENT encerra (`agent_lost`).
- **S7-6 (T-13)** Limites por usuário, ativo, AGENT, organização e `pending`, contados sob trava no banco (corrida provada com transação aberta).
- **S7-7 (T-15)** Quadros presos a (sessão, época do fluxo, organização); o que não coincide é ignorado e contado; nenhum byte cruza sessões.
- **S7-8 (T-06)** Teclas e saída não são persistidas nem logadas (exceto a gravação cifrada); buffers de entrada em tipo zeroizado e `Debug` redigido; credencial nunca passa pelo SERVER.
- **S7-9 (T-12)** Controle de fluxo por crédito; taxa e total por sessão; consumidor lento encerra; sem fila ilimitada.
- **S7-10 (T-14)** Sem retomada: ticket e WebSocket não reabrem sessão; `hello` em 5 s e ≤ 1 KiB antes de autenticar; WebSocket fechado encerra a sessão.
- **S7-11** Inatividade e duração aplicadas no SERVER **e** assinadas para o AGENT.
- **S7-12 (T-17)** Gravação: decidida na abertura; só saída; AEAD com chave dedicada e AAD completa; falha/teto encerram; leitura só de administrador e auditada.
- **S7-13 (T-16)** Auditoria de abertura antes do dado e de encerramento sempre; supervisor fecha órfãs no boot.
- **S7-14** Máquina de estados em duas camadas; finais imutáveis.
- **S7-15 (T-19)** Transporte pedido é o usado: sem *fallback* SSH→Telnet; Telnet exige as duas chaves de DEC-038 e `telnet_enabled` do terminal; mudar o endereço de gestão desliga o Telnet do ativo.
- **S7-16** Sessão de escrita encerrada emite `terminal.write_session_closed`.
- **S7-17** O PHP não decide e não vê o WebSocket; a UI esconde o que o SERVER negaria.
- **S7-18 (T-03)** Suspender usuário/organização ou revogar vínculo/sessão web encerra as sessões ≤ 10 s; organização suspensa recusa novas.
- **S7-19 (T-05)** `TerminalAuthorization` com rótulo de domínio **próprio**; o corpo de pacote ou de `WriteAuthorization` assinado com o rótulo errado não vale (prova com um corpo **íntegro** assinado com o rótulo do pacote, como em 04-T7, senão a mutação sobrevive).

### Provas exigidas

`tests/terminal.rs` (banco, `TARANTULA_TEST_REQUIRE_DB=1`), `terminal_ws.rs` (WebSocket real em loopback com AGENT falso que fala o protocolo), `terminal_recording.rs`. Cada recusa com **controle positivo** no mesmo cenário.

1. **Ticket:** reuso, vencido, outra organização, outro usuário, sessão web revogada, consumido por duas conexões simultâneas (uma vence), consumido e a abertura falha (continua consumido), nunca presente em URL/log/auditoria.
2. **Origin:** ausente, `null`, esquema diferente, porta diferente, host diferente, `public_url` vazia: recusa; correto: abre.
3. **Autorização:** sem grant, grant de outro ativo/escopo, grant vencido (relógio injetado), operador só com `terminal.open` pedindo escrita, Administrador global e da organização **sem** grant (recusados), organização B, organização suspensa, vínculo revogado: `403`/`404` conforme a ordem; todos os papéis na matriz.
4. **Revogação durante a sessão** (um teste por motivo: grant, vínculo, usuário, organização suspensa, sessão web, ativo excluído, AGENT deixa de servir): encerra ≤ 10 s com o código certo; sem revogar, segue aberta. Corrida determinística com transação aberta (a revogação em curso vence a abertura).
5. **Modo leitura/escrita:** leitura sem credencial de leitura ⇒ `409`; com ela, abre; escrita sem interruptor / sem grant `change.apply` / sem TOTP / com TOTP reusado / TOTP errado 5× ⇒ bloqueio (`429`, controle positivo: código certo após expirar o bloqueio abre) / motivo curto ou com segredo plantado ⇒ recusa.
6. **Limites:** o N-ésimo abre e o N+1º não (usuário, ativo, AGENT, organização, `pending`, tickets/min), em corrida determinística; saída acima da taxa/total fecha com o código; consumidor lento fecha; entrada acima do limite fecha.
7. **Relé:** dois AGENTs e dois usuários em paralelo, quadro de sessão/AGENT/época/organização errado ignorado; AGENT cai ⇒ `agent_lost`; SERVER reinicia ⇒ órfãs fechadas.
8. **Gravação:** cifra e decifra; byte trocado, pedaço removido ou reordenado, chave de outra organização, "final" ausente: detectados; teto fecha a sessão; falha de gravação fecha; Operador/Leitor ⇒ `403`; leitura auditada; sem entrada na gravação (teclas plantadas não aparecem).
9. **Segredo ponta a ponta:** senha de equipamento e teclas plantadas; varredura de **todas** as tabelas, quadros do WebSocket, auditoria e logs; o teste precisa achá-las quando plantadas num lugar proibido (controle positivo).
10. **Estados:** cada transição proibida por SQL direto e pelo dono; finais imutáveis; migração duas vezes e `migrations_checksums`.
11. **Telnet:** uma chave desligada de cada vez ⇒ recusa; as duas + `telnet_enabled` ⇒ abre; mudar `management_ip` desliga o Telnet do ativo e a abertura recusa.
12. **Assinatura:** o envelope é verificável por um verificador independente (o do AGENT); adulterado em 1 byte, rótulo do pacote e rótulo da `WriteAuthorization`, chave revogada: recusados.

**Mutações (8; quebrar, ver falhar, restaurar, conferir por hash):** (1) `Origin` não comparado; (2) uso único do ticket (`UPDATE` sem `used_at IS NULL`); (3) revalidação sem `change.apply` em escrita; (4) leitura aceita credencial de escrita; (5) escrita sem o interruptor da organização; (6) rótulo de domínio igual ao do pacote; (7) contagem de limite sem a trava (não atômica); (8) AAD da gravação sem organização/índice. Se uma sobreviver, vira teste novo com controle positivo ou sobrevivente justificado.

### Dependências e riscos

Depende de T1 (revisão), 01R-T5, 03-T5/T6/T9/T10, 04-T5/T7 (TOTP/`reauth_throttles`, `WriteSigner`), 02-T13/T16, e da **aprovação do transporte WebSocket** (Pergunta 4): o relé e as regras são escritos sobre uma interface de quadros (`recv`/`send` de binário e texto com limite) e o adaptador de transporte (axum `ws` ou próprio) é o último passo. Riscos: (a) relé em memória exige afinidade de processo (Pergunta 13); (b) a revalidação a cada 10 s dá o **limite de projeto** da revogação, não uma medição; (c) o proxy do cliente pode quebrar `Upgrade`/subprotocolo (prova em E4); (d) escrita sem *digest* de comando é residual aceito (T1); (e) o gatilho em `assets` toca tabela de outra onda; (f) a gravação ocupa o banco (64 MiB × sessões): dimensionamento não medido.

### Migrações

SERVER `0450` (implementação), `0451` (correção da revisão), `0452` (gravação); `0453–0459` livres. Sem migração do AGENT neste arquivo (ver T8).
