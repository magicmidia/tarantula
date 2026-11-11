> Parte do [CONTRATO-OND-05](../CONTRATO-OND-05.md) (índice, matriz de permissões, regras transversais e perguntas abertas). Um arquivo por tarefa: trilhas paralelas editam arquivos diferentes. **Rascunho (05-T1, revisto em 05-T1b). Revisão do Sênior obrigatória, em conjunto com T7 e T9. Terminal da v1 = SOMENTE LEITURA (decisão do Gerente, provisória); a escrita é o T8-W, fora da v1.**

## Terminal no AGENT (05-T8)

Fontes: [05-T1](05-T1-modelo-de-ameaca-terminal.md) (T-04…T-08, T-12, T-14, T-15, T-18…T-21, T-25), [05-T0](05-T0-protocolo.md) (mensagens e *minor*, congelados antes de tudo), [05-T7](05-T7-terminal-server.md) (`TerminalAuthorizationBody`, congelado por T7 antes de T8 começar), 03-T5 (SSH, chaves de host), 03-T6 (Telnet, DEC-038), 03-T10 (cofre do AGENT), 02-T13 (pacote assinado, `key_id`), 04-T6/T7 (`write_gate`: mesmo padrão de verificação), DEC-025/030/036/038/124, ARQUITETURA ("o navegador não recebe credenciais do ativo nem acessa shell do hospedeiro AGENT"). Código novo: `Tarantula-AGENT/src/terminal.rs` (sessão, relé, limites), `terminal_gate.rs` (verificação da autorização, ordem fixa), migração do AGENT `0040_terminal_authorization_uses.sql`, `tests/terminal_gate.rs`, `tests/terminal_e2e.rs`. Reutiliza `collector/ssh.rs`, `collector/host_keys.rs`, `collector/telnet.rs`, `collector/expect.rs`, `vault.rs`, `package.rs`, `trusted_time.rs`. Edições cirúrgicas em `jobs.rs`/`session.rs`/`package.rs`/`config.rs` (Integrador; índice).

### O que o AGENT faz e não faz

**Faz:** (na v1, somente `READ`) verifica a `TerminalAuthorization` e o pacote, abre **um cliente** SSH ou Telnet para o equipamento com a credencial do **seu** cofre, relaya bytes com janelas de crédito, aplica limites e prazos, fecha ao primeiro sinal de fim, e informa o motivo. **Não faz:** não executa processo local, não abre PTY/shell **do hospedeiro**, não encaminha porta/agente/X11, não interpreta nem registra o conteúdo, não grava em disco, não guarda sessão (o reinício do AGENT encerra todas), não escolhe endereço, porta, credencial ou modo (isso vem assinado e é conferido contra o pacote), não renova prazo.

### Ordem fixa ao receber `TerminalOpen` (falha fechada; **nenhum socket é aberto antes do passo 10**, o de conectar: L1)

Cada passo tem um código de recusa (`TerminalOpenResult.code`, lista fechada abaixo) e um teste com controle positivo.

1. **Pacote:** da organização, ativo (`organization_state = active`), não vencido (DEC-026). Pacote vazio por suspensão, ausente ou vencido ⇒ `package_unavailable` (exceção declarada a DEC-071, Pergunta 11).
2. **Assinatura:** envelope ≤ 2 KiB; `key_id` escolhe uma das ≤ 2 chaves confiáveis; Ed25519 sobre o rótulo `tarantula/terminal-authorization/signature/v1\0` + corpo com prefixo de tamanho, **antes** de decodificar qualquer campo ⇒ `refused_signature`.
3. **Escopo:** `organization_id`, `agent_instance_id`, `asset_id`, `session_id` do corpo coincidem com o fluxo e com o `TerminalOpen`; o ativo consta de `AssetAssignment` do pacote ⇒ `refused_scope`.
4. **Janela:** `not_before ≤ agora < valid_until` e `valid_until − issued_at ≤ MAX_TERMINAL_START_SECONDS` (120 s, constante, provisória) por **tempo comprovado** (DEC-036): não comprovado ⇒ `time_unproven` (**recusa imediata**, sem fila: terminal não é adiável); vencida ⇒ `refused_expired`.
5. **Uso único:** `INSERT` do `id` em `terminal_authorization_uses` (SQLite, chave única) **antes** de conectar; repetição ⇒ `refused_replay`. O reinício não apaga o registro.
6. **Endereço e porta:** `host` assinado **igual** a `AssetAssignment.management_address` do pacote (vazio ⇒ recusa) e fora da **lista de negação fixa** (`contracts::cidr::HARD_DENIED`, a **mesma** implementação do SERVER e da descoberta: 0.0.0.0/8, 127.0.0.0/8, 169.254.0.0/16 incluindo 169.254.169.254, **100.100.100.200/32** (metadados de nuvem dentro de 100.64.0.0/10; L3), 224.0.0.0/4, 240.0.0.0/4, 255.255.255.255) **e do próprio endereço de escuta do AGENT** ⇒ `refused_address`; `port` = padrão do transporte (22/23) ou a declarada pelo modelo do ativo no pacote; **nunca** um valor livre ⇒ `refused_address`.
7. **Transporte:** `ssh`; `telnet` só se o pacote traz `telnet_organization_enabled` **e** `AssetAssignment.telnet_asset_enabled` (DEC-038) ⇒ `transport_not_allowed`.
8. **Credencial e modo (H1):** na v1 só `READ`: `mode = WRITE` ⇒ `mode_unsupported` (o AGENT o recusa **mesmo com assinatura válida**; o T8-W é que o aceita). `credential_id` referenciado no pacote para o ativo **e presente em `terminal_read_credentials`**; **se o mesmo `credential_id` aparece também em `credentials` (a lista de coleta/escrita) do ativo ⇒ `refused_credential`** (disjunção imposta pela terceira camada: SERVER por gatilho nas duas tabelas, API e AGENT); tipo compatível com o transporte; vigente e presente no cofre ⇒ `refused_credential` (modo/lista) ou `credential_unavailable` (ausente/vencida).
9. **Limites:** ≤ 32 sessões por AGENT e ≤ 2 por ativo (provisório) ⇒ `agent_busy`.
10. **Conectar (primeiro socket do fluxo):** SSH: conexão e troca de chaves, **chave de host apresentada igual a uma impressão digital `approved` do pacote** para o ativo (revogada/desconhecida ⇒ `host_key_unapproved`, **antes** de enviar qualquer credencial; sem *trust on first use* no terminal); só então autentica (senha/chave), abre **um** canal, pede `pty-req` e `shell`. Telnet: conexão, negociação (abaixo) e **fluxo de login do modelo** (`session_init`, com a credencial; ausente ⇒ `login_flow_missing`). Falha ⇒ `device_unreachable` ou `authentication_failed`.
11. **Confirmar:** `TerminalOpenResult{ok}`; só então flui dado. Falha em qualquer passo ⇒ `TerminalOpenResult` com o código, nada aberto, nada guardado além do uso único (passo 5).

**Vocabulário `TerminalOpenResult.code`/`TerminalClose.reason` do AGENT** (mapeado pelo SERVER à lista fechada de `close_reason`; desconhecido ⇒ `protocol_error`): `ok`, `mode_unsupported`, `package_unavailable`, `refused_signature`, `refused_scope`, `time_unproven`, `refused_expired`, `refused_replay`, `refused_address`, `transport_not_allowed`, `refused_credential`, `credential_unavailable`, `agent_busy`, `host_key_unapproved`, `login_flow_missing`, `device_unreachable`, `authentication_failed`, `device_closed`, `idle_timeout`, `max_duration`, `server_silent`, `shutdown`, `protocol_error`. Mapeamento: `package_unavailable`/`mode_unsupported`/`refused_signature`/`refused_scope`/`refused_expired`/`refused_replay`/`refused_address`/`transport_not_allowed`/`refused_credential` → `refused_scope`; `server_silent`/`shutdown` → `agent_lost`; os demais mantêm o nome (e `agent_busy`, `login_flow_missing` entram na lista do T7).

### Sessão aberta

- **Relé:** bytes de entrada do SERVER (≤ 8 KiB por quadro) vão ao equipamento; saída do equipamento sai em quadros ≤ 16 KiB **somente enquanto houver crédito** (`TerminalWindow`, janela inicial 256 KiB); sem crédito, o AGENT **para de ler** do equipamento (contrapressão pelo TCP/janela do SSH): nada é descartado nem enfileirado sem limite. O AGENT devolve crédito de entrada ao consumir. **O laço que lê os quadros do SERVER nunca bloqueia (H3, espelho do T7):** a entrega à sessão é `try_send` para um buffer **por sessão** limitado pelo crédito (256 KiB); cheio ⇒ fecha **só aquela sessão** (`protocol_error`) e o laço segue reconhecendo `JobReply`/*pings* e as coletas em andamento.
- **Prazos (relógio monotônico, `Instant`, não o de parede):** `min(idle_seconds assinado, 600)` por **entrada** recebida; `min(max_seconds assinado, 14400)` desde o `ok`. Estourou ⇒ fecha com `idle_timeout`/`max_duration` e avisa. O SERVER também os aplica (T7); o AGENT **não** depende dele para fechar.
- **Silêncio do SERVER:** sem nenhum quadro da sessão (dado, janela ou o *ping* de crédito que o SERVER envia a cada ≤ 15 s) por 45 s ⇒ fecha (`server_silent`). **Fim do fluxo gRPC ou nova sessão da mesma identidade (DEC-124) ⇒ todas as sessões de terminal fecham na hora** (`shutdown`).
- **Redimensionar:** 20–500 colunas × 5–200 linhas; fora disso ⇒ ignora e conta. SSH: `window-change`; Telnet: NAWS.
- **SSH:** o AGENT usa o `russh` já aprovado (DEC-127) com a mesma configuração de algoritmos da coleta; `TERM` fixo `xterm-256color` (ou o de `TTYPE` no Telnet); **não** solicita `exec`, `subsystem`, `env`, `direct-tcpip`/`tcpip-forward`, encaminhamento de agente ou X11.
- **Telnet bruto (só com as duas chaves e `telnet_enabled`; sem TLS, risco rotulado, DEC-038):** negociação aceita apenas ECHO, SGA, TTYPE e NAWS; recusa as demais (`WONT`/`DONT`), **em especial `NEW-ENVIRON`/`ENVIRON`**; subnegociação ≤ 512 bytes; **todo `0xFF` de entrada do usuário é escapado** (`0xFF 0xFF`) e o usuário nunca emite comando IAC; `\r` do usuário segue o NVT (RFC 854: `\r\0`; conferir contra a persona de laboratório); IAC da saída é interpretado e removido. O fluxo de login roda com a credencial do cofre (resposta marcada `secret`, sem eco em log); depois o AGENT cede o canal. Nenhum *fallback* automático entre SSH e Telnet.

### O que o AGENT registra

Apenas, no `log` estruturado existente (vocabulário fechado de `agent_log`, que ganha `terminal.open`, `terminal.close`, `terminal.refused`: fragmento entregue ao dono do vocabulário, e o lote já é sanitizado por T11/OND-04): id da sessão, id do ativo, modo, transporte, código, duração, contagens de bytes. **Nunca** teclas, saída, credencial, banner ou comando. A saída **não** vai ao *spool* nem a arquivo temporário (DEC-025 não se aplica: não há resultado a preservar).

### Dados do AGENT (migração `0040`)

`terminal_authorization_uses (id blob PK, session_id blob, valid_until integer, used_at integer)`; purga de itens vencidos há mais de 1 h, item a item. Nenhuma tabela de sessão (sessões vivem em memória e morrem com o processo).

### Invariantes de segurança

- **A8-1 (T-05)** Assinatura verificada **antes** de decodificar; rótulo de domínio próprio (o de pacote e o de `WriteAuthorization` não valem); ≤ 2 chaves por `key_id`, chave revogada recusa.
- **A8-2 (T-05, T-15)** Organização, AGENT, ativo e sessão do corpo coincidem; ativo no pacote; `id` de uso único persistente (reinício não o apaga).
- **A8-3 (T-18)** Janela de início julgada por tempo comprovado; não comprovado ⇒ recusa imediata; duração por relógio monotônico; nada é renovado.
- **A8-4 (T-08, T-09)** Endereço assinado = `management_address` do pacote e fora da lista de negação compartilhada (`HARD_DENIED`, com 100.100.100.200/32); ativo sem endereço no pacote ⇒ recusa.
- **A8-5 (T-08)** Porta é a do transporte/modelo; nenhum valor livre; sem *scan* (uma conexão por sessão).
- **A8-6 (T-04, H1)** `READ` só com credencial de `terminal_read_credentials` **e ausente** de `credentials` do ativo; `WRITE` não existe na v1; a recusa vale mesmo com assinatura válida. **A8-6b (T-20)** SSH só com chave de host aprovada no pacote, verificada antes de qualquer credencial.
- **A8-7 (T-07)** Nenhum `std::process`/`tokio::process`/PTY local/`portable-pty`/`openpty` em `terminal.rs` e `terminal_gate.rs`; o AGENT é só cliente.
- **A8-8 (T-07)** Canal SSH com somente `pty-req` e `shell`; nada de `exec`, `subsystem`, `env`, encaminhamentos ou X11.
- **A8-9 (T-15)** Sessão presa à organização e ao fluxo; fim do fluxo/nova sessão do AGENT fecha todas; quadro para sessão desconhecida é ignorado e contado.
- **A8-10 (T-12)** Janelas de crédito nos dois sentidos; sem fila ilimitada; limites por AGENT/ativo; saída e entrada limitadas por quadro.
- **A8-11 (T-21)** IAC: entrada escapada, só quatro opções, `ENVIRON` recusada, subnegociação limitada.
- **A8-12 (T-06)** Credencial só em memória (`Zeroizing`), nunca no quadro, no log, na ordem de argumentos, em arquivo temporário ou no `Debug`; nunca enviada ao SERVER.
- **A8-13** Bytes do terminal não vão a disco, `spool`, log ou métrica.
- **A8-14 (T-14)** Silêncio do SERVER (45 s) e fim do fluxo encerram; o AGENT não mantém sessão órfã.
- **A8-15 (T-25, H3)** O laço de leitura de quadros do SERVER no AGENT nunca espera por uma sessão de terminal (`try_send`); sessão lenta não atrasa coleta nem presença.
- **A8-16 (T-04, v1)** `WRITE` é recusado (`mode_unsupported`) mesmo com assinatura válida; `READ` com `credential_id` também presente na lista de coleta/escrita do ativo é recusado (`refused_credential`).

### Provas exigidas

AGENT contra SERVER **falso** que fala o protocolo (`terminal_gate.rs`) e contra os **simuladores do laboratório** (E3; `terminal_e2e.rs`): SSH (`sshd` com persona interativa) e Telnet (persona Python); só rede interna do laboratório.

1. **Gate (cada passo, com controle positivo):** assinatura inválida (1 byte), rótulo do pacote, rótulo da `WriteAuthorization` (corpos **íntegros** assinados com o rótulo errado), chave revogada, organização/AGENT/ativo/sessão trocados, ativo fora do pacote, janela antes/depois, `valid_until − issued_at` acima de 120 s, relógio não comprovado (recusa **sem** abrir socket), replay (inclusive **após reinício**), endereço ≠ pacote, `127.0.0.1`/`169.254.169.254`/**`100.100.100.200`**/multicast (e um IP vizinho de 100.64.0.0/10 **permitido**: controle positivo da lista exata), porta livre, `telnet` com uma chave desligada (cada uma), `READ` com credencial que **também** está em `credentials` do ativo (H1), **`mode = WRITE` com assinatura íntegra** (`mode_unsupported`, 0 sockets), credencial vencida/ausente, chave de host não aprovada/revogada (**a persona nunca recebe a senha**), pacote vazio/vencido, limites 32/2. Um espião de sockets prova **0 conexões** em toda recusa dos passos 1 a 9 (o primeiro socket é o do passo 10).
   - **Laço de leitura (H3):** 32 sessões com o SERVER falso enviando entrada rápida e o consumidor do AGENT parado: o AGENT fecha só as sessões que estouram o buffer (`protocol_error`) e **continua respondendo** `JobReply`/*ping* do mesmo fluxo em limite medido e registrado; mutação: `send().await` no laço faz o teste falhar.
2. **Sessão:** relé nos dois sentidos; crédito (sem crédito, o AGENT não lê; memória limitada ao gerar muita saída); `idle_timeout` e `max_duration` com relógio monotônico injetado; fim do fluxo fecha em ≤ 1 s; silêncio do SERVER fecha aos 45 s; nova sessão da mesma identidade fecha as de terminal; quadro de sessão alheia ignorado.
3. **Sem hospedeiro:** varredura do código-fonte do módulo (sem processo/PTY local) **e** teste de comportamento (a persona SSH registra só `pty-req` e `shell`); mutação que adiciona `exec` falha.
4. **Telnet:** `0xFF` do usuário não vira negociação; `ENVIRON` oferecido recebe `WONT`; NAWS funciona; login do modelo; sem login ⇒ `login_flow_missing`.
5. **Segredo:** senha do cofre e teclas plantadas; varredura de quadros, log, arquivos temporários e SQLite: nada achado, e o teste **acha** quando plantado de propósito (controle positivo).
6. **Mutações (8):** rótulo de domínio igual ao do pacote; uso único não persistente; janela julgada pelo relógio de parede/aceita relógio não comprovado; endereço do pacote não conferido; lista de negação removida; credencial de coleta/escrita aceita em `READ` (disjunção) ou `WRITE` aceito; chave de host verificada **depois** da credencial; `ENVIRON` aceita.

### Dependências e riscos

Depende de T0 (mensagens e *minor*), T7 (`TerminalAuthorizationBody`) e de 03-T5/T6. Um AGENT que recebe `kind` ou quadro que não conhece recusa (`unknown_kind`/`protocol_error`, T0). Nenhuma crate nova: `russh`, `ring`, `tokio` já existem. Riscos: o fluxo de login Telnet depende do que o modelo declara em `session_init` (a conferir em `collector/telnet.rs` antes de implementar; modelos sem login ficam `login_flow_missing`); o `TERM`/`pty-req` e a paginação variam por equipamento (persona não prova firmware); o SERVER pode ser comprometido e assinar o que quiser (T1, "Fora do modelo" 1): o AGENT mitiga conferindo pacote, endereço, credencial e chave de host por conta própria.

### Migrações

AGENT `0040`; `0041` correção da revisão; `0042–0044` livres. SERVER: bloco `0460` reservado e **vazio**.

### T8-W — escrita no AGENT (FORA da v1)

Só com a decisão posterior do responsável pelo terminal de escrita (T7, seção T7-W): o AGENT passaria a aceitar `mode = WRITE` **apenas** com (1) a `TerminalAuthorization` emitida pela rotina atômica do SERVER (H5) e assinada com o rótulo próprio, (2) credencial do vínculo **próprio de escrita**, jamais uma de `terminal_read_credentials` nem herdada de `asset_credentials` (L9), (3) todos os passos 1–11 acima, e (4) a duração por relógio monotônico `min(4 h, validade restante dos dois grants)` (L7). Nada disso é implementado na OND-05.
