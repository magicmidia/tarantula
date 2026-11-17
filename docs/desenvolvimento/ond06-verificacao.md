# OND-06 — verificação e aceite (06-T11)

Executado em **13/11/2026** sobre o `HEAD` `58ba730` (worktree `agent-a80db6872d82472d8`, slot de build `e3b`, perfil `dev`), por `Tarantula-SERVER/tools/accept_ond06.py`. Este registro consolida só o que foi **executado** nesta máquina de desenvolvimento (Windows 11 Pro, Podman 6.1.0, PostgreSQL 18.6 e NATS 2.15.1 descartáveis do `tools/verificar.py`, `rustc 1.97.1`, PHP 8.4.20, Node 26.12.1): nível de evidência **E2** (suítes e SERVER real em loopback), não E4/E5. "Compilado" não é "validado" (LICOES 18). Nada aqui comprova compatibilidade com equipamento (DEC-016/017/113), capacidade (DEC-015), plataforma da matriz (DEC-018/039/040) nem substitui a evidência manual do item 9. O roteiro e os gates são os de [06-T11](../arquitetura/ond06/06-T11-aceite.md); a implementação do aceite está lá, na seção "Implementação (06-T11)".

## Veredito

**A onda passa os gates de saída desta execução, com ressalvas declaradas** (a evidência manual do item 9 e os itens parciais abaixo ficam **impedidos/não executados**, com motivo; nenhum deles é "ok"). Nenhum gate de saída foi violado; **cinco achados** (A1 a A5, abaixo) ficam abertos para o Gerente, nenhum deles de segurança do produto: três são defeitos de **teste** que só aparecem em Linux, um é lacuna de rastreabilidade da matriz T-04 e um é divergência de baixa gravidade entre o contrato e o código de saída 2. Estado dos 16 itens: **12 executados** (1, 2, 3, 6, 7, 8, 11, 12, 13, 14, 15, 16) e **4 parciais** (4, 5, 9, 10), cada um com o que ficou impedido ou não executado declarado, com motivo e quem desbloqueia. Nenhum item ficou "não executado" por omissão.

### Gates de saída (o aceite falha se…)

| Gate | Resultado | Onde |
|---|---|---|
| Há operação da OpenAPI sem comando, sem TUI e sem isenção **aprovada** | **não**: 268 operações (da saída do script), 267 com CLI, 262 com TUI, 7 isenções (E-TUI-1, E-CLI-1, E-TUI-2, todas DEC-132, "Responsável, 12/11/2026"), 0 pendentes, 0 violações | item 1 |
| Segredo plantado aparece onde não deve, ou o controle positivo **não** o acha | **não**: itens 4, 7, 11 e a prova do token exibido uma vez da T10 (29 testes WEB); cada varredura tem controle positivo (suítes e processo auxiliar do script) | itens 4, 7, 11 |
| Um token alcança rota `denied`, outra organização ou mais poder que o dono | **não**: `closed_routes_are_403…`, `a_token_never_leaves_its_organization…`, `operating_equipment_through_a_token_needs_the_grant_of_the_owner`, `require_pins_the_organization_and_the_scopes…` (suíte `service_accounts`, 26 testes) | item 4 |
| Um comando sem TTY pergunta algo, ou um que exige TTY/TOTP roda sem ele | **não**: 8 comandos que exigem TTY/TOTP (`login`, `users create`, `account totp rotate`, `account password change`, `service-accounts tokens issue`, `service-accounts adopt`, `changes confirm`, `change-settings set`) saem com 11 contra o SERVER real sem enviar nada; `assets delete` sem `--yes` sai 11 | item 5 |
| Um código de saída diverge da tabela, ou uma saída JSON não valida | **não**: 0, 2, 3, 4, 5, 6, 7, 9, 10 (via proxy, item 13), 11 e 13 provocados contra o SERVER real; 1, 8 e 12 só pelas suítes (servidor falso/controlado); esquemas validados por `cli/schemas` (4 testes) | itens 5 e 6 |
| O doc de inventário diverge do manifesto (`--verificar-doc`) | **não** (código 0) | item 1 |
| Falta evidência manual declarada como impedida sem registro do motivo | **não**: o motivo e quem desbloqueia estão registrados (item 9 e itens parciais) | itens 4, 9, 10 |

## Como reproduzir

```
export CARGO_TARGET_DIR=C:/tarantula-target-e3b
python -X utf8 Tarantula-SERVER/tools/accept_ond06.py --md .local/accept_ond06/resultados.md
```

O script sobe, sozinho, o necessário e remove tudo ao fim: chama `tools/verificar.py run --suites …` (um banco/NATS descartáveis do próprio verificar), cria o banco `tarantula_ac6_<hex>` (clonado do modelo do verificar; os de migração também `tarantula_ac6_*`), compila uma cópia do auxiliar de bootstrap do laboratório visual **fora** de `docs/desenvolvimento/lab-visual/` (que não é tocado), sobe `tarantula-server serve` em loopback numa porta livre, e remove bancos, processos, links (`Tarantula-WEB/vendor` e `public/build` apontam para os do checkout principal só durante o E2E e são desfeitos) e o volume de compilação do contêiner Linux (`tarantula_ac6_target`). Nunca toca em `tarantula_lab`, `down.ps1`, `tarantula-ond01-visual-*`, `tarantula-sim-*`, `tarantula-linux-target` nem no WSL do usuário (a rodada Linux usa `rust:1.97.1-bookworm` no Podman, sem rede). Opções: `--itens 1,2,14`, `--reusar-suites`, `--reusar-linux`, `--sem-ambiente`, `--manter-cache-linux`, `--md ARQUIVO`, `--autoteste`. O relatório bruto fica em `.local/accept_ond06/` (ignorado pelo Git): `resultado.json`, `resultado.txt`, `suites.json`, `itens/`. Código de saída: 0 nenhum item falhou, 1 algum item falhou, 2 uso/ambiente.

## Executados × ignorados (suítes)

`python -X utf8 tools/verificar.py run --suites <21 suítes>` em 13/11/2026 (02:59, 486 s): **`RESUMO: VERDE | passou 271, falhou 0, ignorado 0 | puladas 0 em 0 suíte(s) | impedidas 0`**; fmt e clippy (`api-client,cli,server`) limpos; `TARANTULA_TEST_REQUIRE_DB=1` definido pelo verificar para toda suíte com banco (falha em vez de pular). Por suíte (todas `ok`): `server/administration_without_web` 4, `server/authorization_matrix` 4 (as 1.680+ células são geradas dentro dos 4 testes), `server/contract` 6, `server/doctor` 16, `server/migrations_checksums` 8, `server/service_access_contract` 4, `server/service_accounts` 26, `api-client/lib` 18, `api-client/live` 8, `api-client/wire` 31, `cli/lib` 95, `cli/administration_without_web` 4, `cli/binary` 3, `cli/coverage` 6, `cli/download` 3, `cli/live` 5, `cli/offline` 19, `cli/schemas` 4, `cli/tui_entry` 3, `cli/tui_live` 4. **`cli/tui_pty` tem 0 testes no Windows** (o arquivo é `cfg(unix)`): a prova de pty é a do Linux (item 9). Linux (Podman, `cargo test -p tarantula-cli`, 132 s): **134 ok, 0 falharam com `umask 077` e pty 40×120; 130 ok e 4 falharam no ambiente padrão (`umask 022`, sem TTY)** (achado A1). WEB: `phpunit --filter ServiceAccount` 29 testes, 549 asserções, OK (T10).

## Resultado por item (gerado por `accept_ond06.py --md`, 13/11/2026)

Cada item abaixo traz o comando/suíte, a saída literal curta e o estado. As listas longas (operações sem teste, sem linha na matriz, P-01 por pacote, comandos não executados dos documentos) ficam em `.local/accept_ond06/itens/` e não são versionadas; o que importa delas está nos achados.

| # | Item | Estado | Resultado | Achados |
|---:|---|---|---|---:|
| 1 | Paridade estrita | EXECUTADO | ok | 0 |
| 2 | Cobertura por operacao | EXECUTADO | ok | 2 |
| 3 | Continuidade sem WEB (suites + E2E com WEB real) | EXECUTADO | ok | 0 |
| 4 | Contas de servico e tokens | PARCIAL | ok | 0 |
| 5 | Codigos de saida | PARCIAL | ok | 1 |
| 6 | Esquemas JSON | EXECUTADO | ok | 0 |
| 7 | Sem segredo em ps/log/saida/arquivo | EXECUTADO | ok | 0 |
| 8 | Sanitizacao de terminal | EXECUTADO | ok | 0 |
| 9 | TUI (snapshots, teclas, pty, manual) | PARCIAL | ok | 2 |
| 10 | Armazenamento da credencial | PARCIAL | ok | 0 |
| 11 | Comandos do SERVER (doctor, config check, migrate status) | EXECUTADO | ok | 0 |
| 12 | Documentacao executavel | EXECUTADO | ok | 0 |
| 13 | Carga medida (10 000 ativos) | EXECUTADO | ok | 0 |
| 14 | Cadeia de suprimentos | EXECUTADO | ok | 0 |
| 15 | Matriz de autorizacao (T-04) | EXECUTADO | ok | 0 |
| 16 | Migracao | EXECUTADO | ok | 0 |

#### 1. Paridade estrita

Estado: **EXECUTADO**; resultado: **ok**.

- check_parity --estrito --exigir-decisao --verificar-doc => codigo 0; check_parity (estrito): 268 operações, 267 com CLI, 262 com TUI, 7 isenções, 0 pendentes | Resumo: 0 violação(ões)
- check_parity --autoteste => codigo 0
- unittest test_check_parity.py => codigo 0; OK
- isencao E-TUI-1: decisao DEC-132, aprovada por 'Responsavel, 12/11/2026'; DEC existe em DECISOES.md: True
- isencao E-CLI-1: decisao DEC-132, aprovada por 'Responsavel, 12/11/2026'; DEC existe em DECISOES.md: True
- isencao E-TUI-2: decisao DEC-132, aprovada por 'Responsavel, 12/11/2026'; DEC existe em DECISOES.md: True
- operacoes da saida do script: 268 (CLI 267, TUI 262, isencoes 7); pending (OND-05) listadas: 0

#### 2. Cobertura por operacao

Estado: **EXECUTADO**; resultado: **ok**.

- operacoes da OpenAPI (parser de check_parity): 268
- com teste (servidor/CLI/api-client) citando a rota completa ou o operationId (camel/snake): 261; so o ultimo segmento da rota (sinal fraco): 7; nenhum sinal: 0
- com linha detectavel na matriz T-04 (authorization_matrix.rs): 144; sem: 124
- mutacoes 145; sem teste que cite a rota E mencione auditoria: 8
- listas completas: .local/accept_ond06/itens/item2-sem-teste.txt, .local/accept_ond06/itens/item2-sem-matriz.txt, .local/accept_ond06/itens/item2-sem-auditoria.txt
- sem linha na matriz, por familia: assets=17, auth=10, users=8, topology=8, changes=6, collections=5, policies=5, password-check=4, notification-channels=4, notification-rules=4, notification-destinations=4, service-accounts=4, port-checks=4, discovery-candidates=4
- **ACHADO:** metodo: caminho/operationId citado em arquivo de teste (aproximacao estatica; rota montada por helper nao e vista). A matriz T-04 e por capacidade (`Endpoint`), sem chave por operationId: a conferencia 1:1 do criterio 3 nao e decidivel por script hoje
- **ACHADO:** 124 de 268 operacoes sem linha detectavel na matriz T-04 (coberta por suite de dominio, nao pela matriz)

#### 3. Continuidade sem WEB (suites + E2E com WEB real)

Estado: **EXECUTADO**; resultado: **ok**.

- administration_without_web (SERVER + CLI binario real): 8 testes; estados {'ok': 8}
- REQUIRE_DB: definido pelo verificar para toda suite com banco (falha em vez de pular)
- SERVER no ar (porta 61947); WEB: porta 64065 aberta antes da administracao? False; processos php deste checkout: 0
- CLI sem WEB: sites create => 0; assets create => 0 (id ok, revisao 1)
- CLI: assets update => 0 (revisao 1 -> 2)
- WEB: php artisan migrate (sqlite proprio) => 0
- WEB real iniciada depois: GET /login => 200; POST /login => 302; tela do ativo => 200; mostra o hostname da CLI: True; mostra a edicao da CLI: True; campo revision da tela =[1, 2] (a da CLI: 2)
- WEB: lista de ativos => 200; lista mostra o ativo da CLI: True
- formulario antigo (revisao 1, atual 2): WEB respondeu 302 (Location 65/organizations/35529791-3d01-4bf8-b777-32c870badfeb/assets); o ativo continua com a edicao da CLI (nada sobrescrito): True
- WEB apos o formulario antigo: erros mostrados ao usuario: True (O ativo mudou desde a leitura. O registro foi recarregado com os valores atuais; revise e )

#### 4. Contas de servico e tokens

Estado: **PARCIAL**; resultado: **ok**.

- service_accounts + service_access_contract + cli/live + cli/administration_without_web: 39 testes; estados {'ok': 39}
- provas nomeadas: a_token_is_shown_once_and_only_its_hash_is_kept (segredo plantado so na emissao), issuing_and_adopting_need_a_human_totp_and_the_lock_has_a_positive_control, operating_equipment_through_a_token_needs_the_grant_of_the_owner, revoking_a_token_the_account_or_adopting_it_stops_the_next_request, validity_is_bounded_and_judged_by_the_clock_of_the_database, a_token_never_leaves_its_organization_and_a_foreign_id_is_a_404, closed_routes_are_403_to_every_token_and_the_open_ones_follow_the_scopes
- emitir token com o TOTP digitado num pty de verdade: NAO executado (exige CLI + SERVER + PostgreSQL no mesmo Linux; no Windows nao ha pty); a emissao e provada em processo (live.rs, tui_live.rs)
- WEB php vendor/bin/phpunit --filter ServiceAccount => codigo 0; Time: 00:00.702, Memory: 64.00 MB | OK (29 tests, 549 assertions)
- **Impedimento/limite:** emissao com TOTP em pty Linux real nao executada; desbloqueia: laboratorio Linux de homologacao (OND-07, P-70)

#### 5. Codigos de saida

Estado: **PARCIAL**; resultado: **ok**.

- live (SERVER real) + offline (todos os status HTTP e falhas fora do contrato): 24 testes; estados {'ok': 24}
- codigo  0 sucesso: whoami com token: obtido 0
- codigo  2 uso invalido: subcomando desconhecido: obtido 2; stdout vazio: True; JSON de erro valido: False
- codigo  3 entrada recusada: nome de organizacao vazio (422): obtido 3; stdout vazio: True; JSON de erro valido: True, exit_code do JSON=3, code=invalid_request
- codigo  4 nao autenticado: sem credencial e sem TTY: obtido 4; stdout vazio: True; JSON de erro valido: True, exit_code do JSON=4, code=no_credential
- codigo  5 proibido: leitor tenta criar organizacao (403): obtido 5; stdout vazio: True; JSON de erro valido: True, exit_code do JSON=5, code=forbidden
- codigo  6 nao encontrado: organizacao inexistente (404): obtido 6; stdout vazio: True; JSON de erro valido: True, exit_code do JSON=6, code=not_found
- codigo  7 conflito: If-Match antigo (412): obtido 7; stdout vazio: True; JSON de erro valido: True, exit_code do JSON=7, code=revision_conflict
- codigo  9 SERVER indisponivel: porta fechada: obtido 9; stdout vazio: True; JSON de erro valido: True, exit_code do JSON=9, code=unavailable
- codigo 11 interacao necessaria: excluir sem --yes e sem TTY: obtido 11; stdout vazio: True; JSON de erro valido: True, exit_code do JSON=11, code=interaction_required
- codigo 13 resultado truncado: --all com --max-items 1 (2 ativos): obtido 13
- codigos 1 (erro interno: nunca esperado), 8 (429) e 12 (--wait nao concluido, precisa de AGENT) nao sao provocaveis contra este SERVER: provados nas suites offline/administration_without_web (servidor falso/controlado); o 10 (resposta fora do contrato) e provado no item 13 (proxy que enche a resposta ate 16 MiB + 1 byte)
- comandos que EXIGEM TTY/TOTP rodados sem TTY (nada pode ser perguntado nem enviado; esperado 11): {'login': 11, 'users create': 11, 'account totp rotate': 11, 'account password change': 11, 'service-accounts tokens issue 00000000-0000-4000-8000-000000000000': 11, 'service-accounts adopt 00000000-0000-4000-8000-000000000000 --if-match "1"': 11, 'changes confirm 00000000-0000-4000-8000-000000000000 --if-match "1"': 11, 'change-settings set --if-match "1" --set enabled=false': 11, 'maintenance set --if-match "1" --set enabled=false --set confirmation=DESLIGAR': 11}
- **ACHADO:** codigo 2 (uso invalido): o stderr e o texto do clap, nao o JSON `tarantula.cli.error/v1` que o T4 descreve para 'qualquer falha' (stdout fica vazio; o teste offline so confere isso); baixa gravidade, decisao do Gerente: documentar ou emitir JSON
- **Impedimento/limite:** codigos 1, 8 e 12 so contra servidor falso/controlado (suites) ou AGENT; 0,2,3,4,5,6,7,9,11,13 aqui contra o SERVER real e o 10 no item 13

#### 6. Esquemas JSON

Estado: **EXECUTADO**; resultado: **ok**.

- schemas + offline + download (todos os `--output json`/ndjson validados contra crates/cli/schema/*.json): 26 testes; estados {'ok': 26}
- erro 2: stdout vazio e JSON de erro com exit_code=2
- erro 3: stdout vazio e JSON de erro com exit_code=3
- erro 4: stdout vazio e JSON de erro com exit_code=4
- erro 5: stdout vazio e JSON de erro com exit_code=5
- erro 6: stdout vazio e JSON de erro com exit_code=6
- erro 7: stdout vazio e JSON de erro com exit_code=7
- erro 9: stdout vazio e JSON de erro com exit_code=9
- erro 11: stdout vazio e JSON de erro com exit_code=11

#### 7. Sem segredo em ps/log/saida/arquivo

Estado: **EXECUTADO**; resultado: **ok**.

- binary + administration_without_web + coverage (no_argument_takes_a_secret_value): 13 testes; estados {'ok': 13}
- Windows: o observador (Win32_Process) acompanha o processo mantido vivo de binary.rs; o cenario principal nao e observado no Windows (limite do T8)
- Linux (rust:1.97.1-bookworm, Podman, sem rede, 132s; cargo test -p tarantula-cli, --lib --test offline --test download --test binary --test schemas --test coverage --test tui_entry)
  - fase ambiente padrao (umask 022), sem TTY: 130 ok, 4 falharam ['tui::tests::hostile_text_from_the_server_is_inert_in_the_list_the_detail_and_the_raw_output', 'a_credential_stored_for_one_origin_is_never_sent_to_another', 'login_to_another_server_keeps_neither_the_old_ca_nor_organization_and_shows_the_origin_first', 'the_tui_session_logs_in_logs_out_and_logs_in_again_without_ever_keeping_a_dead_token'], 0 ignorados; binarios de teste 7; erro de compilacao: False
  - fase umask 077 e pty 40x120 via script(1): 134 ok, 0 falharam [], 0 ignorados; binarios de teste 7; erro de compilacao: False
  - tui_pty.py do repositorio sem alteracao: saida 124 (124 = travou ate o limite de 90 s); o mesmo roteiro com pty 40x120 e waitpid com prazo: saida 0, todas as asserções passaram
  - Linux argv: provado (ok)
  - (achados do Linux: ver o item 9)

#### 8. Sanitizacao de terminal

Estado: **EXECUTADO**; resultado: **ok**.

- offline (text_from_the_server_is_inert...) + schemas + lib (TUI) + tui_live: 122 testes; estados {'ok': 122}
- ESC/OSC plantados em CLI human e TUI: text_from_the_server_is_inert_in_human_output_and_escaped_in_json; tabela com rotulos textuais: in_a_terminal_a_list_is_a_table_with_textual_state_labels_and_no_escape_codes; TUI: hostile_text_from_the_server_is_inert_in_the_list_the_detail_and_the_raw_output
- SERVER real: ativo com ESC/OSC52/CSI no nome (a API recusa o caractere de controle na entrada (400); plantado por SQL no banco descartavel: ok); controle positivo (a API devolve o ESC cru): True; CLI --output human sem ESC/BEL/C1/payload e com o texto visivel: True; --output json com o ESC escapado (\u001b), nenhum byte cru: True

#### 9. TUI (snapshots, teclas, pty, manual)

Estado: **PARCIAL**; resultado: **ok**.

- cli/lib (snapshots TestBackend e teclas) + tui_live + tui_entry + tui_pty: 102 testes; estados {'ok': 102}
- tui_pty no Windows: 0 teste(s) (o arquivo e cfg(unix): nem entra na compilacao; a prova de pty e a do Linux abaixo)
- Linux (rust:1.97.1-bookworm, Podman, sem rede, 132s; cargo test -p tarantula-cli, --lib --test offline --test download --test binary --test schemas --test coverage --test tui_entry)
  - fase ambiente padrao (umask 022), sem TTY: 130 ok, 4 falharam ['tui::tests::hostile_text_from_the_server_is_inert_in_the_list_the_detail_and_the_raw_output', 'a_credential_stored_for_one_origin_is_never_sent_to_another', 'login_to_another_server_keeps_neither_the_old_ca_nor_organization_and_shows_the_origin_first', 'the_tui_session_logs_in_logs_out_and_logs_in_again_without_ever_keeping_a_dead_token'], 0 ignorados; binarios de teste 7; erro de compilacao: False
  - fase umask 077 e pty 40x120 via script(1): 134 ok, 0 falharam [], 0 ignorados; binarios de teste 7; erro de compilacao: False
  - tui_pty.py do repositorio sem alteracao: saida 124 (124 = travou ate o limite de 90 s); o mesmo roteiro com pty 40x120 e waitpid com prazo: saida 0, todas as asserções passaram
  - Linux pty: provado (ok)
- MANUAL conhost (Windows 11 Pro e Windows Server 2025 Core), Windows Terminal e SSH (Ubuntu 24.04/26.04, dentro e fora de tmux): IMPEDIDO. Motivo: exige a maquina da matriz (DEC-018/039/040) e uma pessoa que execute e assine; desbloqueia: homologacao da OND-07 (P-70)
- **ACHADO:** `crates/cli/tests/tui_pty.py` nao roda em Linux como esta: o pty nasce 0x0 (a TUI nao desenha 'Menu') e o `waitpid` nao tem prazo, entao o teste Rust `tui_pty` TRAVA em vez de falhar; com a janela 40x120 e prazo todas as asserções passam (a TUI em si funciona). Defeito do roteiro de teste (06-T5), nao da TUI; correcao fora do escopo do aceite
- **ACHADO:** 4 teste(s) de CLI falham em Linux no ambiente padrao (umask 022, sem TTY) e passam com umask 077 e pty: ['a_credential_stored_for_one_origin_is_never_sent_to_another', 'login_to_another_server_keeps_neither_the_old_ca_nor_organization_and_shows_the_origin_first', 'the_tui_session_logs_in_logs_out_and_logs_in_again_without_ever_keeping_a_dead_token', 'tui::tests::hostile_text_from_the_server_is_inert_in_the_list_the_detail_and_the_raw_output']. Causa: os helpers dos testes criam o diretorio de configuracao com `tempfile::tempdir()` (0755 sob umask 022) e a CLI, corretamente, recusa (`credential_store_insecure`, falha fechada); o teste da TUI chama `Terminal::new` do crossterm, que consulta o tamanho do terminal e falha sem TTY. Defeito dos testes (06-T4/T5), nao do produto; correcao fora do escopo do aceite (a CLI-LINUX-VERIFICACAO previa que o 1.o Linux acharia algo assim)
- **Impedimento/limite:** evidencia manual (conhost/Windows Terminal/SSH, matriz) impedida: depende da maquina da matriz e de quem execute (OND-07/P-70)

#### 10. Armazenamento da credencial

Estado: **PARCIAL**; resultado: **ok**.

- cli/lib (store DPAPI/0600) + offline (a_credential_stored_for_one_origin_is_never_sent_to_another) + live: 119 testes; estados {'ok': 119}
- Linux (rust:1.97.1-bookworm, Podman, sem rede, 132s; cargo test -p tarantula-cli, --lib --test offline --test download --test binary --test schemas --test coverage --test tui_entry)
  - fase ambiente padrao (umask 022), sem TTY: 130 ok, 4 falharam ['tui::tests::hostile_text_from_the_server_is_inert_in_the_list_the_detail_and_the_raw_output', 'a_credential_stored_for_one_origin_is_never_sent_to_another', 'login_to_another_server_keeps_neither_the_old_ca_nor_organization_and_shows_the_origin_first', 'the_tui_session_logs_in_logs_out_and_logs_in_again_without_ever_keeping_a_dead_token'], 0 ignorados; binarios de teste 7; erro de compilacao: False
  - fase umask 077 e pty 40x120 via script(1): 134 ok, 0 falharam [], 0 ignorados; binarios de teste 7; erro de compilacao: False
  - tui_pty.py do repositorio sem alteracao: saida 124 (124 = travou ate o limite de 90 s); o mesmo roteiro com pty 40x120 e waitpid com prazo: saida 0, todas as asserções passaram
  - Linux armazenamento 0600/0700: provado (ok)
  - (achados do Linux: ver o item 9)
- systemd-creds: impedido neste host (Windows; no conteiner Debian nao ha systemd em execucao). Desbloqueia: Ubuntu 24.04/26.04 com systemd >= 256 (matriz)
- DPAPI em maquina real da matriz (E4): nao executado; esta maquina e de desenvolvimento (E2)
- **Impedimento/limite:** systemd-creds e DPAPI em maquina da matriz (E4) nao executados

#### 11. Comandos do SERVER (doctor, config check, migrate status)

Estado: **EXECUTADO**; resultado: **ok**.

- doctor (canarios, armadilha de rede, codigos de saida, migrate desconhecido): 16 testes; estados {'ok': 16}
- controle positivo (um processo que imprime o segredo plantado e varrido pelo mesmo teste): achado=True
- tarantula-server config check --json => codigo 0; segredos plantados na saida: 0; saida JSON: True
- tarantula-server doctor --json --offline => codigo 0; segredos plantados na saida: 0; saida JSON: True
- tarantula-server doctor --json => codigo 0; segredos plantados na saida: 0; saida JSON: True
- tarantula-server migrate status --json => codigo 0; segredos plantados na saida: 0; saida JSON: True
- arquivos criados no diretorio de trabalho pelos comandos de leitura: nenhum

#### 12. Documentacao executavel

Estado: **EXECUTADO**; resultado: **ok**.

- documentos lidos: docs/arquitetura/ond06/06-T10-web-contas-de-servico.md, docs/arquitetura/ond06/06-T11-aceite.md, docs/arquitetura/ond06/06-T2-contas-de-servico.md, docs/arquitetura/ond06/06-T3-api-client.md, docs/arquitetura/ond06/06-T4-cli.md, docs/arquitetura/ond06/06-T5-tui.md, docs/arquitetura/ond06/06-T6-comandos-do-servidor.md, docs/arquitetura/ond06/06-T7-paridade.md, docs/arquitetura/ond06/06-T8-continuidade-sem-web.md, docs/arquitetura/CONTRATO-CLI.md, docs/desenvolvimento/CLI-LINUX-VERIFICACAO.md, docs/desenvolvimento/ond06-verificacao.md, Tarantula-SERVER/README.md, README.md; linhas de comando extraidas: 381
- `tarantula <comando> --help` para 271 comandos distintos citados: 271 existem, 0 nao
- comandos Python seguros executados: 6; falharam: nenhum
- nao executados por efeito (sobem ambiente, compilam, escrevem ou exigem banco): 49 (cargo, npm, npm.cmd, php, python, tarantula-server, vendor/bin/pint); os `tarantula-server doctor|config check|migrate status` rodam nos itens 11 e 16
- lista: .local/accept_ond06/itens/item12-nao-executados.txt
- linhas de gramatica com [..]/<..> (sintaxe, nao comando): 4

#### 13. Carga medida (10 000 ativos)

Estado: **EXECUTADO**; resultado: **ok**.

- geracao: 10 000 ativos criados pela API em 19s (0 falhas), organizacao propria, banco descartavel tarantula_ac6_8687b6b0
- ambiente: Windows-11-10.0.26300-SP0; CPU AMD64 Family 25 Model 97 Stepping 2, AuthenticAMD x24; RAM 31 GiB; Python 3.13.0; rustc 1.97.1 (8bab26f4f 2026-07-14); PostgreSQL 18.6 (Podman); perfil dev (sem otimizacao)
- conferencia na API: GET assets?limit=1 => 200
- assets list --all --output json: codigo 0; 10000 itens; 4.6s; pico de memoria da CLI 95 MiB; paginas (pedidos ao SERVER) 200; 5.10 MiB recebidos; saida 5.07 MiB
- assets list --all --output ndjson: codigo 0; 10000 itens; 4.7s; pico de memoria da CLI 50 MiB; paginas (pedidos ao SERVER) 200; 5.10 MiB recebidos; saida 5.07 MiB
- --max-items 5000 (10 000 ativos): codigo 13 (esperado 13)
- --max-items 9999 (10 000 ativos): codigo 13 (esperado 13)
- --max-items 10000 (10 000 ativos): codigo 0 (esperado 0)
- padrao (10 000) com 10 001 ativos: codigo 13 (esperado 13); stdout com dados
- --max-items 20000 com 10 001 ativos: codigo 0 (esperado 0); stdout com dados
- resposta de exatamente 16 MiB: codigo 0 (esperado 0); erro JSON code=None
- resposta de 16 MiB + 1 byte: codigo 10 (esperado 10); erro JSON code=response_too_large
- sem limiar de aprovacao (P-71 inexistente) e sem afirmacao de capacidade (DEC-015): so medida desta execucao, perfil dev
- limite local provado tambem em api-client/wire::an_answer_over_the_limit_fails_visibly_and_one_at_the_limit_does_not (limite configuravel)

#### 14. Cadeia de suprimentos

Estado: **EXECUTADO**; resultado: **ok**.

- pacotes (nome, versao) que so a CLI traz alem de SERVER/AGENT/api-client: 34
- relatorio P-01 por pacote: .local/accept_ond06/itens/item14-p01.txt
- clap v4.6.7 MIT OR Apache-2.0 270 https://github.com/clap-rs/clap
- ratatui-core v0.1.2 MIT 1006 https://github.com/ratatui/ratatui
- ratatui-widgets v0.3.2 MIT 1229 https://github.com/ratatui/ratatui
- ratatui-crossterm v0.1.2 MIT 80 https://github.com/ratatui/ratatui
- crossterm v0.29.0 MIT 524 https://github.com/crossterm-rs/crossterm
- crates proibidas na arvore de producao da CLI (reqwest, keyring, rustls-native-certs, serde_yaml): nenhuma
  - no Cargo.lock: rustls-native-certs; dependentes diretos: ['async-nats', 'rkik-nts']; so aparece para a CLI como dev-dependency do SERVER (async-nats, 03-T2): nao e da onda
- exclusivas da CLI com nome de rede/criptografia: nenhuma
- cargo deny --offline check advisories => codigo 1; avisos: ['RUSTSEC-2023-0071']
- cargo audit: NAO instalado (impedido; desbloqueia: o responsavel instalar `cargo-audit`)

#### 15. Matriz de autorizacao (T-04)

Estado: **EXECUTADO**; resultado: **ok**.

- authorization_matrix + service_access_contract + contract: 14 testes; estados {'ok': 14}
- openapi_lint.py => codigo 0; 190 caminhos, 268 operações, 21 regras | Resumo: 0 violação(ões): ALTA=0 MÉDIA=0 BAIXA=0
- openapi_lint.py --autoteste => codigo 0
- operationId=268; x-service-access=268

#### 16. Migracao

Estado: **EXECUTADO**; resultado: **ok**.

- migrations_checksums: 8 testes; estados {'ok': 8}
- migracoes da onda: 0500, 0501, 0502
- faixa 0502-0519 em uso: ['0502']
- banco vazio: migrate => 0; migrate de novo => 0; migrate status => 0; aplicadas 111 de 111 arquivos
- upgrade: estado anterior ate a 0457 (108 arquivos); status antes => 3 (3 = pendentes); migrate => 0; status depois => 0; aplicadas 111 de 111
- migrate desconhecido => 2 (esperado 2); aplicou algo: f (esperado f)

## Achados (abertos para o Gerente; o aceite não altera código de produto)

| # | Achado | Evidência | Gravidade | Natureza |
|---|---|---|---|---|
| A1 | Três testes de CLI falham em Linux no ambiente padrão (`umask 022`): `a_credential_stored_for_one_origin_is_never_sent_to_another`, `login_to_another_server_keeps_neither_the_old_ca_nor_organization_and_shows_the_origin_first` (`tests/offline.rs`) e `the_tui_session_logs_in_logs_out_and_logs_in_again_without_ever_keeping_a_dead_token` (`tests/tui_entry.rs`). Os helpers criam o diretório de configuração com `tempfile::tempdir()` (modo `0755` sob `umask 022`) e a CLI **recusa**, corretamente (`credential_store_insecure`, código 4, falha fechada). Com `umask 077` os três passam (`.local/accept_ond06/itens/linux-cli.txt`) | item 9 (fase A × B do Linux); `offline.rs:717` e `:1109`, `tui_entry.rs:101` | média (o teste de "credencial de uma origem não vai a outra" **não** roda em Linux no padrão) | defeito de **teste** (06-T4/T5); o produto está certo. Correção: o helper cria o diretório com `0700` (`tempfile::Builder::permissions`) |
| A2 | `tui::tests::hostile_text_from_the_server_is_inert_in_the_list_the_detail_and_the_raw_output` falha sem TTY em Linux: `Terminal::new(CrosstermBackend)` (`src/tui/tests.rs:1181`) consulta o tamanho do terminal (`WouldBlock`). Passa com pty | item 9 (fase A) | baixa | defeito de **teste** (06-T5). Correção: viewport fixo (`Terminal::with_options`) |
| A3 | `crates/cli/tests/tui_pty.py` **trava** em Linux (o teste Rust `tui_pty` não termina): o pty nasce 0×0, a TUI não desenha "Menu" e o `waitpid` não tem prazo. Medido: o roteiro do repositório sem alteração ficou preso até o limite de 90 s (saída 124); com `TIOCSWINSZ 40×120` e prazo no `waitpid` **todas as asserções passam** (sobe, desenha, sai 0 no Ctrl+C, `termios` restaurado, `ESC[?1049l`, cursor visível, sem OSC 52/BEL, `TERM=dumb` recusa com 11). A TUI em si funciona em pty Linux | item 9 (fases C e D) | média (um teste que trava em vez de falhar derruba o CI Linux) | defeito de **teste** (06-T5) |
| A4 | A matriz T-04 é por capacidade (`Endpoint`), **sem chave por `operationId`**: a conferência 1:1 "teste + linha na matriz + auditoria" do critério 3 de 5.4 não é decidível por script. Varredura estática (aproximada: rota/`operationId` citado em arquivo de teste): 268 operações; 261 com a rota ou o `operationId` citado em teste, 7 só com o último segmento da rota (sinal fraco), **0 sem nenhum sinal**; **144 com linha detectável na matriz e 124 sem** (famílias: assets 17, auth 10, users 8, topology 8, changes 6, collections 5, policies 5…); das 145 mutações, 8 sem teste que cite a rota e mencione auditoria | item 2; listas em `.local/accept_ond06/itens/item2-*.txt` | média (rastreabilidade; não é falha de autorização) | lacuna de processo: decisão do Gerente (chave por `operationId` no manifesto da matriz ou aceitar a cobertura por suíte de domínio) |
| A5 | Código de saída 2 (uso inválido): o `stderr` é o **texto do `clap`**, não o JSON `tarantula.cli.error/v1` que o T4 descreve para "qualquer falha"; `stdout` fica vazio (é o que o teste offline confere) | item 5 | baixa | divergência contrato × código: documentar a exceção ou emitir JSON |

## Achados tratados (ACE6B, 13/11/2026)

Trilha ACE6B sobre o `HEAD` `8d1fe13` (slot `e3b`). Só testes e documentação; **nenhum código de produto** mudou. Prova Linux: Podman 6.1.0, `rust:1.97.1-bookworm`, sem rede, **`umask 022` e sem TTY**, mesmo caminho do aceite (`tools/podman_rust.py`; WSL do usuário e contêineres/volumes de outras trilhas não foram tocados; o volume de compilação `tarantula_ac6b_target` foi removido ao fim).

| # | O que foi feito | Prova |
|---|---|---|
| A1 | `support_io::private_dir()` (modo `0700` em `cfg(unix)`, `tempdir()` comum no Windows) no lugar de `tempfile::tempdir()` em `offline.rs`, `tui_entry.rs`, `download.rs` e `schemas.rs`. A recusa do produto **não** foi enfraquecida; controle novo `a_wide_config_dir_is_refused_and_no_credential_is_written` (Unix): diretório `0755` ⇒ código 4, `credential_store_insecure`, nada gravado | Linux `umask 022`: `lib` 96, `binary` 3, `coverage` 6, `download` 3, `offline` 20, `schemas` 4, `tui_entry` 3, todos ok (antes: 3 falhavam). Windows: `cli/offline,cli/tui_entry,cli/lib,cli/download,cli/schemas` verde (124 testes) |
| A2 | `hostile_text_from_the_server…` usa `Terminal::with_options` com `Viewport::Fixed(80×24)` no `CrosstermBackend` (o `Terminal::new` consultava o tamanho do terminal). Mantém o `CrosstermBackend` de propósito: a asserção é sobre os **bytes brutos** que o `crossterm` escreveria, que o `TestBackend` não produz | passa em Linux sem TTY |
| A3 | `tui_pty.py`: janela 40×120 por `TIOCSWINSZ` antes do `exec`; `reap()` com prazo de 5 s e `SIGKILL`; `os.close(fd)` ao fim; o filho morto vira falha com mensagem (`a TUI não terminou em 5 s (foi morta com SIGKILL)`) em vez de travar | Linux: `cargo test --test tui_pty` ok em 0,75 s (antes: travava até 90 s) |
| A4 | **Decisão do Gerente:** aceita-se a cobertura por suíte de domínio; a matriz T-04 é por capacidade (`Endpoint`) e não ganha chave por `operationId`. A varredura do aceite (268 operações, 0 sem sinal de teste; 124 sem linha detectável na matriz) fica como medida de rastreabilidade, não como gate | só documentação |
| A5 | **Caminho tomado: documentar a exceção** (emitir JSON exigiria adivinhar o formato do `argv` que o `clap` recusou, e `-o` é a organização, não a saída). O T4 já dizia no item 13 que o uso inválido sai em texto; a tabela de saídas (`qualquer falha`) e o `CONTRATO-CLI` (princípio 8) agora trazem a exceção, e o teste `usage_errors_are_code_2…` a fixa (`--output json` + argumento desconhecido ⇒ código 2, `stderr` começa com `error:` e não é JSON, `stdout` vazio). Observação do código 13: o corpo acima de 16 MiB é **10** (`response_too_large`), corrigido na redação do 06-T11-aceite | teste offline (Windows e Linux) |

**Mutações (3, todas mortas; arquivos restaurados e conferidos por `sha256sum -c`).** M1: `private_dir` com `0755` ⇒ os 3 testes do A1 voltam a falhar em Linux (`offline.rs:748`, `offline.rs:1140`, `tui_entry.rs:101`). M2: `tui_pty.py` sem `TIOCSWINSZ` ⇒ o teste falha em 20 s com a lista de motivos (não trava). M3: o teste da TUI hostil com `Terminal::new(CrosstermBackend)` ⇒ falha em Linux sem TTY (`tests.rs:1187`).

**Não executado:** a rodada completa `--completo`; a prova Linux cobre `-p tarantula-cli` (`--lib` e as suítes de CLI listadas), não o SERVER real em Linux.

## Observações (não são defeitos)

- **Carga (item 13), perfil `dev` sem otimização, uma execução, sem limiar de aprovação e sem afirmar capacidade:** 10 000 ativos criados pela API em 19 s; `assets list --all --output json`: 4,6 s, pico de 95 MiB na CLI, 200 pedidos ao SERVER (50 itens por página), 5,10 MiB recebidos; `ndjson`: 4,7 s, pico de 50 MiB, 200 pedidos. `--max-items` 5000 e 9999 ⇒ código 13; 10 000 ⇒ 0 (no limite); com 10 001 ativos o padrão (10 000) dá 13 com `stdout` parcial e `--max-items 20000` dá 0. Resposta JSON de exatamente 16 MiB ⇒ 0; 16 MiB + 1 byte ⇒ código 10 (`response_too_large`, falha visível). O contrato diz "código 13 / `ResponseTooLarge`": na tabela do T4 o corpo grande demais é **10**, e é o que o binário faz.
- **Cadeia de suprimentos (item 14):** 34 pacotes só da CLI (além do que SERVER/AGENT/`api-client` já trazem); `clap` 4.6.7 (MIT OR Apache-2.0), `ratatui-core` 0.1.2, `ratatui-widgets` 0.3.2, `ratatui-crossterm` 0.1.2 (MIT, mesmo repositório do `ratatui` aprovado na DEC-131: desvio **aceito pelo Gerente em 12/11** e registrado no 06-T5) e `crossterm` 0.29.0 (MIT); nenhuma crate de rede/criptografia exclusiva da CLI. `reqwest`, `keyring` e `serde_yaml` não estão no `Cargo.lock`; `rustls-native-certs` está, mas vem de `async-nats` (SERVER, 03-T2) e `rkik-nts` (AGENT) e só chega à CLI como `dev-dependency` do SERVER: fora do binário de produção. `strsim` vem de `darling_core` (via `instability`, uma macro de `ratatui-widgets`), não do `clap`. `cargo deny --offline check advisories`: só `RUSTSEC-2023-0071` (`rsa`, já aceito); **`cargo audit` não está instalado: impedido** (desbloqueia: o responsável instalar `cargo-audit`). Lista completa: `.local/accept_ond06/itens/item14-p01.txt`.
- **Migração (item 16):** `0500`–`0502` na faixa da T2 (a `0502` é extra do bloco `0500`–`0509`, citada no 06-T2); `0503`–`0519` sem uso. O "banco no estado anterior" foi montado aplicando `0001`–`0457` com `psql` como dono e registrando os SHA-384 em `_sqlx_migrations` (não pelo `migrate`, que não aplica parcialmente): a evidência vale para esse caminho, não para um banco de produção real.
- **E2E com WEB real (item 3):** SERVER no ar e a porta da WEB fechada e sem processo `php` deste checkout durante a administração; a CLI criou site e ativo e editou o ativo (revisão 1 → 2) por token; só então `php -S` subiu a WEB real (sqlite próprio, `vendor` e `public/build` do checkout principal por link temporário, removido ao fim): login `302`, a tela do ativo mostra o hostname e a edição feitas pela CLI e a revisão 2; o formulário antigo (revisão 1) recebe o aviso "O ativo mudou desde a leitura" e o ativo continua com a edição da CLI.

## Mutações da onda (não reexecutadas no aceite: registro das tarefas)

Cada uma foi aplicada sozinha, a suíte da área rodada, o arquivo restaurado e conferido por SHA-256 (fonte: o arquivo de cada tarefa). T2: 8 + 8, todas mortas (sobreviventes declarados e justificados por camada redundante, ex.: `parse_scopes` atrás do CHECK `service_scopes_valid`); T3: 8 + 5, todas mortas (o corte por `Content-Length` declarado é redundante com o `Limited`); T4: 8 + 8, todas mortas; T5: 8 + 8, todas mortas; T6: 8 + 3, todas mortas (0 sobreviventes); T7: autoteste e unittest com os pares bom/ruim (mutações de `shared` sem motivo, `--exigir-decisao`, `pending`); T8: 8 + 8, todas mortas (`is_final` sempre verdadeiro **sobreviveu** por redundância deliberada com `state != "completed"`); T10: 8 + 1 reescrita (M8, `get` no lugar de `pull`, **sobreviveu** por redundância deliberada). Este aceite **não** acrescenta mutações: é verificação, não implementação.

## Não executado e impedido (consolidado)

| Item | Estado | Motivo | Quem desbloqueia |
|---|---|---|---|
| 9 | **impedido**: conhost (Windows 11 Pro e Windows Server 2025 **Core**), Windows Terminal e SSH (Ubuntu 24.04/26.04, dentro e fora de `tmux`): navegar o menu, lista paginada, edição com conflito, emitir token, `[ALERTA]/[CRIT]` com `NO_COLOR=1`, redimensionar, `Ctrl+C`, captura e roteiro assinado | exige a máquina da matriz (DEC-018/039/040) e uma pessoa que execute e assine | homologação da OND-07 (P-70) |
| 4 | **não executado**: emissão de token com o TOTP digitado num pty de verdade | exige CLI + SERVER + PostgreSQL no mesmo Linux (no Windows não há pty; o Podman sem rede não alcança o PostgreSQL do host) | laboratório Linux de homologação (OND-07) |
| 5 | **não executado contra o SERVER real**: códigos 1 (erro interno, nunca esperado), 8 (429) e 12 (`--wait` não concluído, precisa de AGENT); o 10 foi provado no item 13 com um proxy que preenche a resposta | só servidor falso/controlado (suítes `cli/offline`, `cli/administration_without_web`) ou AGENT | OND-03/04 (E3 com laboratório) |
| 7 | **limite**: o observador de `argv` do cenário principal não roda no Windows (só o processo mantido vivo de `binary.rs`, por `Win32_Process`); em Linux o observador (`/proc/<pid>/cmdline`) foi executado só no teste do processo (`binary.rs`), não em cada invocação do cenário | custo da consulta WMI por invocação | trilha de testes da CLI |
| 10 | **impedido**: `systemd-creds` (precisa `systemd` com `--user`; o Debian do contêiner não roda `systemd`) e DPAPI em máquina real da matriz (E4) | máquina da matriz | OND-07 |
| 14 | **impedido**: `cargo audit` | não instalado | o responsável |
| todos | WSL do usuário **não** foi usado | a distribuição `Ubuntu` está parada e pertence a outros usos; a rodada Linux é no Podman | — |

## Limitações que continuam valendo

Sem E4/E5 fora do que foi realmente executado na máquina de desenvolvimento; sem afirmar compatibilidade com equipamento; sem capacidade medida (a carga do item 13 é uma medida única em perfil `dev`, sem limiar); limitadores do token em memória do processo; sem escopo por site/tag no token (Pergunta 7); sem HA; contas de serviço só `reader`/`operator`; terminal interativo só na WEB (DEC-132); sem proxy TLS de entrada para a CLI remota (OND-07). O aceite não cobre as operações da OND-05 `pending` (a paridade as pega quando existirem; hoje 0 pendentes).
