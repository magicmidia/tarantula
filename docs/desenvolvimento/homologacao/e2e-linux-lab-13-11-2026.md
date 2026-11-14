# Laboratório ponta a ponta Linux (trilha E2ELAB, 13/11/2026)

Trilha `E2ELAB`, slot de build `p2b`. Fecha a seção 4 ("C. Ponta a ponta: NÃO FEITO") de [laboratorio-2-13-11-2026](laboratorio-2-13-11-2026.md): **SERVER real + AGENT real (Linux, mTLS real, inscrição real) + personas do laboratório, tudo dentro de contêineres Podman em rede interna**, sem nenhuma alteração em código de produto. É **E3** ("validado em simulador"): somente a rede Podman `--internal`; nenhum equipamento real, nenhuma rede externa, **simulador não certifica suporte** (DEC-016/113). **E4 continua exigindo máquina nativa da matriz (DEC-040) e não é afirmado.** Os resultados abaixo vêm da saída literal de `tools/e2e-lab/e2e_lab.py`, em 13/11/2026.

**Resumo honesto.** Os cinco cenários rodaram e fecharam (1: 11/11, 2: 21/21, 3: 18/18, 4: 9/9, 5: 20/20 verificações, positivas e negativas). Para chegar neles o laboratório encontrou **seis fatos do produto que os testes anteriores não mostravam** (seção 6); o mais grave é que **o terminal remoto não abre contra um AGENT cuja hora vem de NTS real**: ele só abriu num ensaio com o relógio NTS do laboratório adiantado em relação ao SERVER. Esse achado é registro para o Gerente, não correção.

## 1. Ambiente e versões

| Item | Valor |
|---|---|
| Host | Windows 11 Pro 10.0.26300; Python 3.13.0; Podman 6.1.0 sobre WSL2 (amd64, 16 GiB) |
| Base do código | commit `a0f6a75` do worktree da trilha (nenhum arquivo de produto alterado) |
| Compilação Linux | contêiner `docker.io/library/rust:1.97.1-bookworm` (ID `897e260d0a1a`), `--network none`, registro de crates do host somente-leitura, `cargo build --release --locked --offline -p tarantula-server -p tarantula-cli -p tarantula-agent`; volume de cache `tarantula_e2elab_target` (removido ao fim). `tarantula-server` 33 965 192 B, `tarantula` 13 190 160 B, `tarantula-agent` 20 092 680 B (strip) |
| Imagem de laboratório | `localhost/tarantula_e2elab_node:1` = `debian:bookworm-slim` (ID `d4c45f66efc5`) + os binários acima + `tarantula-lab-helper` + `tarantula-lab-nts`. **Não é entrega de produto** (o produto usa `packaging/oci`); sem `apt`, sem rede |
| Terceiros | PostgreSQL `postgres:18.6` (`29754c7520f4`), NATS `nats:2.15.1` (`58b0a4334d90`) com token e JetStream, imagem de personas `localhost/tarantula-sim-debian:1` (`1759d7c8246e`; também é o contêiner do cliente de teste) |
| Rede | `tarantula_e2elab_net` (`--internal`, sem saída). O **pod** `tarantula_e2elab_pod` junta PostgreSQL, NATS, SERVER, NTS e cliente de teste num mesmo espaço de rede (o REST do SERVER só escuta em loopback: `server_config.rs:179-184`); o AGENT fica **fora do pod**, em duas redes (`tarantula_e2elab_net` e `tarantula-sim-net`, a das personas), e alcança o SERVER e o NTS pelo IP do pod |
| Personas usadas | `ssh-mikrotik` (catálogo `mikrotik.routeros`), `ssh-lab-write` (escrita), `ssh-lab-pty` (terminal), `ssh-huawei-vrp` (achado). Todas de `docs/desenvolvimento/lab-sim`; **o AGENT de produção alcança as personas pelo IP interno** (a política de produção nega só 127.0.0.0/8) |

## 2. O que foi construído (`tools/e2e-lab/`, infraestrutura de laboratório)

| Arquivo | Papel |
|---|---|
| `e2e_lab.py` | `build`, `up`, `run [--cenarios N,...]`, `down [--purge]`, `selftest` (estilo `accept_ond06.py`; só biblioteca padrão). Todo `rm`/`stop` passa por `so_nosso()`: só nomes com o prefixo `tarantula_e2elab_` |
| `lab_core.py`, `lab_infra.py`, `lab_seed.py`, `lab_agent.py`, `lab_scen*.py` | contêineres e volumes, PKI de teste, semeadura **pela API real do SERVER**, AGENT, cenários |
| `build_linux.py` | compila para Linux no contêiner Rust (reaproveita `tools/podman_rust.py`) |
| `client_api.py`, `ws_client.py`, `pty_drive.py` | rodam **dentro** do espaço de rede do SERVER (cliente REST, cliente WebSocket RFC 6455 à mão, acionador de console interativo por pseudoterminal) |
| `nts-lab/` | **servidor NTS-KE + NTP autenticado (RFC 8915) mínimo**, crate fora do workspace, só crates já no `Cargo.lock` (`aes-siv`, `rustls`, `tokio`, `rand`). Existe porque o AGENT só aceita hora confiável por NTS e **toda** coleta, escrita e terminal depende dela (DEC-036); sem ele nenhum job roda. Foi validado pelo próprio AGENT real (`time_trusted` no log) |
| `Containerfile` | a imagem de laboratório |

Sem dependência nova de produto; sem código de produto alterado. Na execução original (seção 6, achado 2) o roteiro usava o modelo `lab.write-ios.e2e`, derivado em memória de `lab.write-ios.ssh.json`; **desde a trilha TFIX o roteiro publica o arquivo de LAB2 como está** (o derivado foi removido; ver a seção 9).

O que `up` faz, em ordem, tudo com segredos descartáveis só em `.local/e2elab/`: imagem; rede, volumes e pod; CA e certificados de teste (openssl no contêiner Rust, chave da CA nunca sai dele); PostgreSQL com os papéis de `docs/operacao/instalacao.md` (nenhum SUPERUSER além do `postgres` do contêiner); NATS; `tarantula-server migrate`; lista de senhas assinada (chave de assinatura descartada) e **bootstrap do administrador** pelo `tarantula-lab-helper` (o mesmo auxiliar do laboratório visual; o `bootstrap` interativo de produção **não** foi exercitado); **PKI gerenciada completa** (`pki init-root`, `init-intermediate`, `sign-intermediate`, `import-intermediate`; raiz em volume à parte); `config check --json` (todas as regras `ok`); `serve`; modelos publicados por `models publish`; organizações, usuários, vínculos, URL pública da instância (o `Origin` do terminal), inscrição do AGENT (`check`, `init`, `enroll --token-stdin` com grant de uso único emitido pela API), agendas de status que dão **cobertura** ao ativo (sem elas o job fica `no_agent_assigned`: `migrations/0161_collection_jobs_review.sql:464-476`), ativos apontando para o IP interno das personas, credenciais, chaves de host aprovadas, política de credencial e grants (`collection.run`, `terminal.open`, `change.apply` ao operador, concedidos por **outro** administrador).

Chave de assinatura de pacotes: a semente vai ao SERVER e a **pública** (derivada em Python puro, RFC 8032, com teste no `selftest`) ao `agent.toml`. O AGENT instalou o pacote assinado (`package_installed`), o que prova a correspondência.

## 3. Comandos exatos

```
python -X utf8 -B docs/desenvolvimento/lab-sim/lab_sim.py up          # personas (sem --telnet; contêineres tarantula-sim-*)
python -X utf8 tools/e2e-lab/e2e_lab.py build                         # ~10 min na primeira vez; cache em tarantula_e2elab_target
python -X utf8 tools/e2e-lab/e2e_lab.py up                            # ~5 min (inclui esperas de passo TOTP de 30 s)
python -X utf8 tools/e2e-lab/e2e_lab.py run [--cenarios 1,2,3,4,5]    # 1 a 3 e 5: minutos; 4: ~25 min (espera de 15 min, ver 4.4)
python -X utf8 tools/e2e-lab/e2e_lab.py down [--purge]                # --purge também remove binários e o cache de compilação
python -X utf8 tools/e2e-lab/e2e_lab.py selftest                      # 21 verificações, sem contêiner
python -X utf8 -B docs/desenvolvimento/lab-sim/lab_sim.py down --purge
```

`selftest` (saída literal): `selftest: todas as verificacoes passaram` (Ed25519 contra o vetor 1 da RFC 8032 com controle negativo, TOTP contra o vetor da RFC 6238, fingerprint SSH, recusa de nomes fora do prefixo —`tarantula_lab`, `tarantula-ond01-visual-postgres`, `tarantula-linux-target`, `tarantula_vfy_pg`, `tarantula-sim-net`—, modos 0700/0600 do tar, quadros WebSocket, semântica do relatório, 6 chaves distintas de 64 hex, `agent.toml` com a chave **pública**, REST só em loopback).

## 4. Cenários (cada um com controle positivo e negativo)

Notação: `[+]` positivo, `[-]` negativo (tem de ser recusado), `[o]` observação.

### 4.1 Cenário 1: coleta por job contra persona — EXECUTADO, 11/11

- `[-]` operador **sem** grant `collection.run`: `HTTP 403 forbidden`; operador de **outra** organização: `HTTP 404 not_found`; modelo inexistente: `HTTP 422 model_not_found`.
- `[+]` modelo do **catálogo** `mikrotik.routeros` contra `ssh-mikrotik`: job `completed`, `outcome: changed`, versão gravada e corrente (`sanitized_sha256` `f81c7eb508e23b84…`), conteúdo com 38 das 43 linhas da fixture (as outras são comentários normalizados). `[o]` segunda coleta idêntica: `outcome: unchanged`, mesma versão (deduplicada por hash).
- `[+]` modelo de laboratório contra a persona de escrita: `completed`; o SERVER extraiu o fato `firmware = 17.9.4a`.
- `[+]` auditoria tem `collection.accepted` e `config.version_created`. `[-]` **nenhum** dos 7 segredos de teste (senhas das personas, senha do administrador, chaves) aparece nos logs do SERVER nem do AGENT (`{'tarantula_e2elab_server': 0, 'tarantula_e2elab_agent': 0}`).
- Informativo (achado 3): `huawei.vrp` contra `ssh-huawei-vrp` (persona paginada) **falha** com `step_timeout`.

### 4.2 Cenário 2: escrita contra `lab-write-ios` — EXECUTADO, 21/21

Fluxo real: coleta-base → prévia → mudança → **confirmação humana (grant + TOTP)** → autorização assinada pelo SERVER → entrega ao AGENT → aplicação → verificação → leitura de volta → auditoria.
- `[+]` prévia: comandos renderizados pelo modelo `[configure terminal, vlan 121, name E2E-LAB-121, end]`; mudança criada.
- `[-]` sem grant `change.apply`: `403`; operador de outra organização: `404` (na prévia e na confirmação); VLAN 9999: `blocked=['param_rejected']`; **sem** TOTP: `403 reauthentication_failed`; `digest` diferente: `409 preview_stale`.
- `[+]` confirmação (grant + TOTP): `state=authorized`, validade explícita de 914 s (autorização `issued 1794609721`, `valid_until 1794610621` = 15 min).
- `[+]` AGENT real aplicou: eventos `requested, authorized, prepared, started, verifying, completed`. **Leitura independente no equipamento** (estado da persona): `antes={}` `depois={"vlans": {"121": "E2E-LAB-121"}}`. Leitura de volta pelo SERVER: versão corrente contém `vlan 121`/`E2E-LAB-121` (versões 2→3; a verificação pós-aplicação é quem a grava e a nova coleta dá `unchanged`).
- `[+]` autorização no SERVER: `state=used`, uso único; auditoria com `change.confirmed`, `change.prepared`, `change.started`, `change.verifying`, `change.completed`.
- `[-]` reconfirmar a mudança concluída: `409 change_closed` e a persona não muda. `[-]` **grant vencido** (20 s): previa `200` dentro da validade (controle) e `403` depois.
- A rejeição por **autorização vencida chegando ao AGENT** está no cenário 4.

O primeiro `run` completo do dia deu 19/21 neste cenário: as duas falhas eram **do roteiro** (o estado da persona de escrita sobrevive a `down`/`up` deste laboratório e a VLAN 121 já estava aplicada de uma execução anterior). Corrigido com `resetar_persona()` no início do cenário; o cenário 2 foi repetido sozinho e deu 21/21 (acima). Os outros quatro vêm do mesmo `run` completo.

### 4.3 Cenário 3: terminal somente leitura pelo WebSocket — EXECUTADO, 18/18 (com um achado grave)

- `[+]` credencial de leitura do terminal declarada (TOTP; **tem de ser outro perfil** que o de coleta: `credential_not_disjoint`), gravação ligada, `agent_online: true`, `read.available: true`.
- `[-]` sem grant `terminal.open`: `403` sem ticket; modo `write`: `422 terminal_mode_unsupported` (DEC-137); `Origin` de outra página: `403 Origin not allowed`; sem `Origin`: `403`; ticket que ninguém emitiu: `refused_scope`.
- `[o]` **ACHADO (6.1):** abrir o terminal com o `Origin` correto e o ticket no primeiro quadro termina em `end code=time_unproven` — também depois de esperar 20 s por uma amostra NTS nova.
- Ensaio com o relógio NTS do laboratório **adiantado 20 s**: `[+]` `101`, subprotocolo `tarantula.terminal.v1`, **ticket no primeiro quadro**, `ready` (`mode: read`, `transport: ssh`, `recording: true`, `window_bytes: 262144`); `[+]` tráfego **bidirecional** contra a persona SSH com PTY: `show version` enviado, saída do equipamento recebida (`…Configuration register is 0x2102 … SIM-IOS-01> exit`); `[+]` encerramento (`end code=device_closed`), sessão `closed` no SERVER; `[-]` o **mesmo ticket** reutilizado: `refused_scope`.
- Gravação: `[-]` o operador que abriu a sessão recebe `403` ao baixá-la; `[+]` o administrador baixa e decifra a saída gravada (`output_hex` contém a saída do equipamento). A gravação só tem a **saída**.
- `[+]` controle: com o relógio NTS exato de volta o AGENT recupera a hora confiável (coleta conclui).

### 4.4 Cenário 4: AGENT parado/religado, autorização vencida, SERVER fora do ar — EXECUTADO, 9/9

- Mudança confirmada com o AGENT recém-parado (`state=authorized`) e coleta pedida: `[-]` com o AGENT parado o job fica `accepted` sem resultado (`waiting_reason=awaiting_agent`, depois `agent_offline`); `[+]` o SERVER passa a ver `presence=offline`.
- Espera de 641 s (a janela online da autorização é **fixa em 15 min**; o teto da política de escrita offline não aceita valor curto: `ceilings.manual out_of_range` até 120 s).
- `[+]` AGENT religado: **o mesmo job pendente conclui** (`completed`, `unchanged`), novo `agent_started` e `time_trusted` antes de operar. `[-]` **autorização vencida**: a mudança termina `failed` com `closed_code=authorization_expired`, autorização `revoked`, **equipamento intacto** (`persona_igual=True`).
- SERVER parado por 75 s: `[+]` o AGENT registra `sync_unavailable` e segue vivo; ao voltar, `sync_restored` e o que ficou guardado é entregue e confirmado (`attempted/confirmed/remaining` = `8/8/0`, `4/4/0`); um job novo completa.

### 4.5 Cenário 5: backup, restauração, cerca e reconciliação — EXECUTADO, 20/20

`tarantula-server backup` roda na imagem do PostgreSQL (traz `pg_dump`), com o binário do SERVER por volume.
- `[+]` `backup create` (`database_bytes 2221372`, 75 artefatos, `latest_migration 541`, pin SHA-256 do manifesto) e `backup verify` com o pin; `[-]` pin errado: `exit=4 manifest_pin_mismatch`.
- Depois do backup criou-se uma organização (marcador). SERVER original parado. `[+]` `backup restore` em **banco novo vazio** (`state: held`, 22 sessões revogadas, 75 artefatos copiados, `pending_migrations: 0`); `[-]` segunda restauração no mesmo banco: `target_not_empty`; `[+]` `backup check --restored`: `missing_total 0`, `orphans_total 0`; `backup status`: `held`.
- Segundo SERVER sobre o banco restaurado, **mesmas chaves e mesma PKI**: `[+]` tem os dados do backup e **não** o marcador posterior; `[+]` a cerca revogou as concessões `change.apply`/`terminal.open` (causa `restored`); `[-]` retido, o canal de AGENTs fica desligado: `last_seen_at` do AGENT não avança em 45 s (`presence` herdado do backup aparece como `delayed`/`online`: ver 6.6).
- `[+]` **`backup reconcile` interativo** (por pseudoterminal: login, senha, TOTP, `LIBERAR`, observação): `Restauração reconciliada e registrada na auditoria. REINICIE o SERVER…`; `backup status`: liberado. Reinício: `[+]` o **AGENT reconecta** por mTLS (`last_seen_at` volta a avançar, identidade e vínculo `active`), `sync_restored`; `[+]` uma coleta nova pelo SERVER restaurado, com o AGENT real e a persona, é aceita e conclui; `[-]` `change.apply` seguiu revogado (operador sem prévia). `[o]` o SERVER original (banco original) continua com o que veio depois do backup.

## 5. Evidência: o que passa de nível

| Capacidade | Antes | Agora |
|---|---|---|
| Coleta por job com SERVER, AGENT e persona de ponta a ponta | E2 só com equipamento em processo | **E3** (cenário 1) |
| Escrita com grant, TOTP, autorização assinada, entrega, aplicação, leitura de volta, auditoria e rejeições | E2 (SERVER) + E3 só no lado AGENT | **E3** (cenários 2 e 4) |
| Inscrição real + mTLS gerenciado + NTS autenticado + AGENT em Linux | E2 (testes em processo) | **E3** (`up`) |
| Terminal pelo WebSocket com AGENT real e persona PTY | E2 (AGENT simulado) | **E3 somente com o relógio NTS adiantado**; **sem** ele, recusado (achado 6.1): não validado |
| Backup coordenado, restauração em banco novo, cerca, `reconcile`, AGENT reconectando | E2 (drill sem AGENT) | **E3** (cenário 5) |

Nada disto é E4 (sem máquina da matriz) nem E5. A persona de escrita **não é equipamento de fabricante**.

## 6. Achados para o Gerente (nada foi corrigido: a trilha não altera código de produto)

> **Atualização TFIX (13/11/2026): os achados 1, 2 e 6 foram corrigidos e o 3 diagnosticado; ver a seção 9.** O texto abaixo é o registro original.

1. **GRAVE: o terminal remoto não abre com hora NTS real.** O SERVER cria a autorização do terminal no `hello` com `issued_at = not_before = v_now` (`Tarantula-SERVER/migrations/0450_terminal.sql:853-857`); o AGENT recusa quando o início não está **provado no passado** e não adia terminal (`Tarantula-AGENT/src/terminal_gate.rs:323-327`, `judge(not_before)` → `TIME_UNPROVEN`). Como a hora do AGENT são amostras do **passado** (a cada ~16 s), o início de uma autorização de **agora** nunca está provado. Evidência: todas as tentativas com o `Origin` correto e o ticket válido terminaram em `time_unproven` (log do AGENT `terminal_refused`; 5 sessões seguidas num diagnóstico, e depois de 20 s de espera); só abriu com o NTS do laboratório adiantado 20 s. A causa foi **deduzida do código e confirmada pelo ensaio do adiantamento, não isolada alterando o produto**. Os testes anteriores injetam hora exata. Proposta: `not_before` recuado (ou tolerância) e/ou adiar em vez de recusar.
2. **O fato `firmware` do modelo de escrita não existe pelo caminho real.** O `lab.write-ios.ssh` (LAB2) extrai `firmware` do fluxo `version` (`facts.collect`), e o SERVER recusa coletar esse fluxo (`422 flow_not_collectable`, `Tarantula-SERVER/src/collections_api.rs:253`); sem o fato a prévia de `set_vlan` sai `blocked=['precondition_unmet']`. O roteiro usa o derivado `lab.write-ios.e2e` (a captura da versão entra no fluxo de configuração). Vale decidir se modelos de escrita devem declarar fatos no fluxo `config.collect`.
3. **`huawei.vrp` (catálogo, persona paginada `ssh-huawei-vrp`) falha pelo caminho de job com `step_timeout`**, enquanto o motor passa em `catalog_lab` (LAB). `mikrotik` e `lab-write` (sem paginação) passam. Hipótese: algo na paginação (`---- More ----`) no caminho de job; **não investigado**.
4. **Cobertura de AGENT exige agenda de status** (`no_agent_assigned` sem ela): é o desenho (`0161…:464-476`), mas não aparece na instalação nem no fluxo de inscrição.
5. **A autorização de escrita online é fixa em 15 min e o teto offline recusa valores curtos** (`ceilings.manual out_of_range` até 120 s): provar "vencida no AGENT" custa 15+ min. Não é defeito.
6. **`presence` do banco restaurado mostra o `last_seen_at` do backup** (`online`/`delayed` por até 120 s) mesmo com o canal desligado: a tela de administração pode enganar logo depois de uma restauração. Menor.
7. Observação: logo após confirmar, o AGENT adia a mudança 2 vezes por `time_untrusted` (log `change_deferred`) e a retoma; coerente com DEC-036.

## 7. O que continua NÃO provado

- **E4/E5.** Nenhuma máquina da matriz; AGENT e SERVER só em Debian bookworm de contêiner, sem systemd, como root, sem Windows.
- **Terminal com hora NTS exata** (achado 6.1). Telnet (desligado por padrão), terminal de escrita (DEC-137 proíbe), terminal pela **WEB** (PHP/nginx/navegador; aqui o cliente é Python no espaço de rede do SERVER, sem o proxy TLS do operador).
- **O servidor NTS é meu e mínimo**: prova o AGENT contra um servidor RFC 8915 *neste* lab, não contra `chronyd`/NTP público; sem rotação de chaves/cookies do lado do servidor além do que o AGENT exercitou.
- Escrita offline com autorização longa (DEC-020), `restore`/correções automáticas (04-T5), Telnet, descoberta, port-check, topologia com dados de persona, agendas de coleta, notificações, exportação Git (o SERVER não tem `git` na imagem de laboratório), S3, carga (nenhuma medição), vários AGENTs, AGENT compartilhado entre organizações, ensaio de 30 dias.
- **Bootstrap interativo de produção** (o laboratório usa o auxiliar `tarantula-lab-helper`), `.deb`/imagens de produção (aqui são binários de laboratório), `compose.yaml`.
- O **cenário 4 usa uma espera real de 641 s**, e o cenário 3 só abre com o NTS adiantado: são limitações do ensaio, não propriedades do produto.
- Não conferido: o `Origin` por proxy TLS, `--network` DNS (nomes por `--add-host`), recusas do SERVER por relógio do host fora da validade do certificado de teste (30 dias).

## 8. Limpeza e estado final

Ver o registro no relatório da trilha: ao fim rodam `e2e_lab.py down --purge` e `lab_sim.py down --purge`; confere-se `podman ps -a`, volumes e redes (só sobram os de outros projetos) e `verificar.py status`. Nenhum recurso de outro projeto (`tarantula_lab`, `down.ps1`, `tarantula-ond01-visual-*`, `tarantula-linux-target`, `tarantula-ond00-*`, `tarantula_vfy_*`) foi tocado; o laboratório de personas estava parado no início e foi devolvido a esse estado.

## 9. Atualização TFIX (13/11/2026): o que mudou nos achados 1 a 6

**Nomenclatura:** este documento usa "achado N" (seção 6). Os comentários do código e do roteiro usam rótulos da trilha: "TFIX 1" = achado 1, "TFIX 2" = achado 2 e "TFIX 4" = **achado 6** (presença do banco restaurado).

Trilha `TFIX` (slot `e3`, volume de cache `tarantula_tfix_target`, via `TARANTULA_E2ELAB_TARGET_VOLUME`). Mesmo laboratório (E3, rede Podman interna, personas do repositório, nenhum equipamento real); binários recompilados da árvore da trilha. Resultados da saída literal de `e2e_lab.py` em 13/11/2026: cenário 1 11/11, cenário 2 21/21, cenário 3 **16/16** (era 18/18 com duas observações do achado que saíram), cenário 5 **21/21** (era 20/20; uma verificação nova). O cenário 4 **não** foi repetido (a espera de 15 min não é afetada por esta trilha).

| Achado | Estado agora |
|---|---|
| 1 (terminal não abre com hora NTS exata) | **Corrigido no AGENT.** `terminal_gate::NOT_BEFORE_TOLERANCE_SECONDS` (30 s; **60 s** depois da revisão do Sênior, trilha TOL, ver `05-T8-terminal-agente.md`): o passo 4 julga `not_before − tolerância`; só o início, nunca `valid_until` nem a hora não comprovada (DEC-036). Sem migração e sem mudar o protocolo (nenhum código novo; início adiante além de 30 s continua `refused_expired`). Prova em processo: `Tarantula-AGENT/tests/terminal_gate.rs::a_clock_a_little_behind_the_server_opens_the_terminal_but_only_at_the_start_of_the_window` (na versão de 30 s: 1/5/29/30 s atrás abre, 31 s recusa; hoje 59/60 abrem e 61 recusa, e uma amostra de ~25 s com o relógio do banco ~20 s adiantado abre; amostra de 15 s alargada abre; intervalo que atravessa o início tolerado e hora não comprovada ⇒ `time_unproven`; fim sem tolerância), 4 mutações mortas. **No laboratório, com o NTS EXATO** (o artifício de adiantar 20 s e as duas observações do achado saíram do cenário 3): `101`, `tarantula.terminal.v1`, ticket no primeiro quadro, `ready`, tráfego bidirecional (`show version` enviado, saída da persona recebida), `end device_closed`, mesmo ticket ⇒ `refused_scope`, gravação decifrada pelo administrador e `403` ao operador; log do AGENT sem nenhum `terminal_refused`. O servidor NTS do laboratório mantém o parâmetro de adiantamento (`tarantula-lab-nts … [adiantamento-s]`), agora **sem uso** no roteiro. |
| 2 (`firmware` pelo caminho real) | **Defeito do modelo de laboratório, corrigido nele.** O fluxo `version` é `facts.collect` e `POST /collections` só coleta `config.collect` (`collections_api.rs:253`); os fatos saem das capturas do fluxo de coleta **que a coleta manual executa** (`POST /collections` só coleta `config.collect`). `lab.write-ios.ssh.json` (e o `.telnet.json`, mesmo defeito) agora captura `show version` **depois** da configuração no `running_config` (a captura `config` continua a primeira, o que o teste `lab_write_t15` compara) e lê `firmware` de `running_config.version`. O roteiro deixou de derivar o modelo em memória (`lab.write-ios.e2e` removido): publica o arquivo de LAB2 como está; cenário 1: `fato firmware extraido pelo SERVER` = `17.9.4a`, cenário 2 inteiro (prévia sem `precondition_unmet`). **Dívida (E2E não cobre o caminho de agenda `facts`):** o diagnóstico acima vale para a coleta manual. Existe o caminho real por **agenda** de tipo `facts` (`Tarantula-SERVER/src/schedules.rs:62-96,692-718`, `ingest_facts`; catálogo `aruba.aoscx.json:192`), que enfileira `facts.collect` e extrai os fatos do fluxo `version`; o roteiro de laboratório **não o exercita** (nenhum cenário cria agenda `facts`). Os fatos do modelo de escrita pelo caminho de agenda continuam sem prova ponta a ponta. O arquivo `.telnet` **não** foi exercitado (Telnet continua desligado no laboratório); a mudança é a mesma e só foi conferido que o modelo compila (`device_model::compile`, teste temporário, não mantido). |
| 3 (`huawei.vrp` paginada, `step_timeout`) | **Diagnosticado, sem correção de produto; é a persona.** O motor da persona (`personas/engine.py`, `Session.emit`) escreve `---- More ----` **seguido de `
`** e então bloqueia em `readline()` esperando uma **linha**; o AGENT (`collector/engine.rs`, `read_loop`) só reconhece a página quando o marcador é a **linha em andamento** (o fim do texto lido) e envia a tecla do modelo (`" "`, `ssh.rs:785`) **sem** fim de linha. Com o `
` o marcador nunca é o fim do texto, o AGENT espera o prompt, a persona espera um Enter: nenhum lado avança até o `step_timeout`. Confirmado na persona (saída em bytes: `----`, ` More `, `----`, `
`) e no próprio `catalog_lab.rs`, que só passa porque o teste põe um `PagerShim` declarado como "adaptação de teste" (engole a quebra, entrega a tecla como Enter). Um equipamento real deixa o marcador sem quebra e avança com uma tecla, caso que os testes do motor (`collector_engine`) já cobrem. **Correção sugerida, fora desta trilha** (arquivo da persona, `docs/desenvolvimento/lab-sim/personas/engine.py`): marcador sem `
` e leitura de **um** caractere no avanço (e apagar o marcador). O cenário 1 segue registrando `huawei.vrp` como `failed`/`step_timeout` (observação). |
| 4 | Ver o achado 6. |
| 5 (autorização de escrita fixa em 15 min / teto offline) | Sem mudança (não é defeito). |
| 6 (presença do banco restaurado) | **Corrigido no SERVER.** `tarantula-server serve` sabe, ao iniciar, se o banco está retido (`restore_hold::read`) e passa `AppState::with_agent_channel_held(true)`; `agent_admin` deriva `presence.state = offline` para todo AGENT enquanto o processo está nesse estado (derivada na hora do pedido, nunca armazenada; `last_seen_at_unix_seconds` segue sendo o fato que o SERVER tem, o do backup). Escolhido `offline` (valor que o contrato, o WEB e a CLI já tratam como "sem contato", ver `overview.ts`) em vez de um estado novo `unknown`/"retido": um estado novo muda enum OpenAPI, api-client, validação PHP e rótulo da tela (visual não aprovado). Só a descrição do OpenAPI mudou (`openapi_lint` 0 violações); se o Gerente quiser o estado "retido" visível, é decisão de produto/UI. Prova: `Tarantula-SERVER/tests/agent_admin.rs::a_held_server_never_shows_the_backup_last_contact_as_presence` (detalhe e listagem; controle: o mesmo registro num SERVER vivo diz `online`; mutação que ignora `held` morta) e, no laboratório, cenário 5: `presence=offline last_seen=…` com o banco `held`. O cenário 5 continua provando que o `last_seen_at` não avança. |

Limpeza: `e2e_lab.py down --purge`, volume `tarantula_tfix_target` e imagem `tarantula_e2elab_node:1` removidos, `lab_sim.py down --purge`; `podman ps -a`, volumes, redes e pods voltaram ao estado do início (só restos de outros projetos).

## 10. Atualização ACE34 (13/11/2026): achado 3 fechado

A persona foi corrigida (marcador sem quebra de linha, uma tecla, marcador apagado; arquivo da persona, nenhum código de produto): ver [laboratorio-3-13-11-2026](laboratorio-3-13-11-2026.md). Cenário 1 do laboratório ponta a ponta (prefixo `tarantula_ace34_`): `huawei.vrp` contra `ssh-huawei-vrp` agora **conclui** pelo caminho de job (era `failed`/`step_timeout`) e o conteúdo gravado é a configuração inteira, sem o marcador; o cenário 1 passou a **exigir** isso (verificação positiva no lugar da nota informativa). As demais seções deste documento continuam como registradas.
