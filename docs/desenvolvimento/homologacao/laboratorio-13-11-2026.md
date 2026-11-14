# Aceite de laboratório de personas (13/11/2026)

Trilha `LAB`. O laboratório de personas (`docs/desenvolvimento/lab-sim`, DEC-042/113/126) estava parado: `verificar.py status` dizia "laboratório de personas: fora do ar - personas paradas", e por isso as suítes de laboratório foram PULADAS ou IMPEDIDAS em todas as ondas. Este arquivo registra a subida, as suítes, os cenários de aceite (OND-05 T11 e o que a OND-04 deixou para o laboratório), a limpeza e, com o mesmo peso, **o que NÃO foi provado**. Tudo é **E3** ("validado em simulador"): somente loopback e a rede Podman `--internal`; nenhum equipamento real, nenhuma rede real; **simulador não certifica suporte** (DEC-113). Resultado de agente é relato: os números abaixo vêm da saída literal dos comandos.

## Ambiente (13/11/2026)

| Item | Valor |
|---|---|
| Host | Windows 11 Pro 10.0.26300; Python 3.13.0; rustc/cargo 1.97.1; Podman 6.1.0 sobre WSL2 (`podman-machine-default`, 12 vCPUs, 2 GiB) |
| Imagem das personas | `localhost/tarantula-sim-debian:1` (ID `7ba121d89f41`, criada em 24/10/2026; Debian 12, OpenSSH 9.2p1, Net-SNMP 5.9.3, Python 3.11); **não foi reconstruída** (o hash de `personas/` + `images/debian/` bate com o rótulo da imagem, então não houve `apt` nem rede) |
| L2 | NATS 2.15.1 (`docker.io/library/nats`, `58b0a4334d90`), toxiproxy 2.12.0 (`3edf5d14625b`) |
| PKI de teste | gerada na subida por `lab_sim.py pki` (contêiner `rust:1.97.1-bookworm`, `--network none`) em `.local/lab-sim/pki` da árvore de trabalho; segredos em `.local/lab-sim/sim/` (ignorados pelo Git, nunca impressos) |
| Slot de build | `CARGO_TARGET_DIR=C:/tarantula-target-e3` em todo `cargo` e `verificar.py` |

## 1. Subida e catálogo de personas

```
python -X utf8 -B docs/desenvolvimento/lab-sim/lab_sim.py up --telnet
python -X utf8 -B docs/desenvolvimento/lab-sim/lab_sim.py smoke-sim
python -X utf8 tools/verificar.py status
```

- `up --telnet`: 21 contêineres `tarantula-sim-*` (NATS, toxiproxy, 8 SSH, 3 Telnet, 2 REST, 6 SNMP) em `running`, rede `tarantula-sim-net` (`--internal`) presente. Os contêineres de uma subida anterior (parados, com montagens da outra cópia do repositório) foram recriados porque a especificação mudou (as montagens apontam para `.local/lab-sim` desta árvore); nada de outro projeto foi tocado.
- `smoke-sim`: **`RESULTADO: 98 aprovadas, 0 falhas, 3 não executadas (de 101)`**. As 3 não executadas são o SNMP v2c lido pelo HOST (`UDP publicado não alcança o host no WSL`, ConnectionResetError 10054, a mesma limitação do README do lab-sim; cada uma tem a variante "[rede interna]" aprovada). O resultado inclui o isolamento (portas publicadas só em `127.0.0.1`; o IP de rede local do host não aceita conexão) e as falhas por toxiproxy (latência de 800 ms, corte, restauração).
- `verificar.py status` com o laboratório no ar: `laboratório de personas: no ar (Telnet sim)`.
- Catálogo de personas × [compatibilidade.md](../../operacao/compatibilidade.md): as personas SSH/Telnet/REST/SNMP existentes cobrem Cisco IOS (SSH, Telnet, SNMP), FortiOS (SSH, REST), Junos (SSH, chave pública), MikroTik (SSH), Aruba AOS-CX (SSH, SNMP) e ArubaOS-Switch (SSH, Telnet), Huawei VRP (SSH, Telnet, SNMP) e SNMP genérico: exatamente as 34 linhas da matriz gerada. Duas personas **não aparecem** na matriz porque nenhum modelo do catálogo as usa: `ssh-cisco-legacy` (negociação legada, usada por `collector_ssh_lab`) e `rest-aoscx` (REST do AOS-CX; só `smoke-sim`). Famílias sem persona continuam `E2 (só o modelo)`/`E0`: `aruba.os-switch` e `aruba.os-switch.telnet` por SNMP, FortiOS/Junos/MikroTik por SNMP, MikroTik por REST.
- Evidência do catálogo refeita (`run_model_evidence.py`, `evidence/20261113T193225Z-catalogo.json`): validação do catálogo `14 passed`, motor do AGENT `1 passed`, **59 execuções aprovadas, 0 falhas, 0 não executadas**. `python -X utf8 tools/check_docs.py --gerar` só trocou a linha de fonte da matriz (a tabela de 34 linhas ficou idêntica) e `python -X utf8 tools/check_docs.py` saiu com `0 violação(ões)`.

## 2. Suítes de laboratório (`tools/verificar.py run --suites ...`)

Primeira execução (laboratório no ar, `--telnet`), antes de adicionar os testes novos:

```
python -X utf8 tools/verificar.py run --suites catalog_lab,collector_rest_lab,collector_ssh_lab,collector_snmp_real,collector_telnet,jobs_e2e,schedule_e2e,storage_guard
RESUMO: VERDE COM RESSALVAS | passou 79, falhou 0, ignorado 0 | puladas 2 em 2 suíte(s) | impedidas 1 | 181s
  PULADA agent/schedule_e2e x1: no zone changes its clock in the next 40 days
  PULADA agent/storage_guard x1: TARANTULA_TEST_SMALL_VOLUME not set
  IMPEDIDA agent/collector_snmp_real: exige o snmpd do laboratório pela rede interna do Podman (agent-snmp.md); o UDP publicado não alcança o host Windows
```

| Suíte | Resultado (testes) | Observação |
|---|---|---|
| `catalog_lab` | 1 passou | motor do AGENT × personas SSH/Telnet/REST (a evidência E3 do catálogo, acima) |
| `collector_ssh_lab` | 9 passaram | chave de host desconhecida/trocada/revogada, senha errada contada, perfil legado, chave pública, leitura cancelável |
| `collector_rest_lab` | 4 passaram | CA de teste, ponto de confiança, rotas hostis (redirect, 8 MiB, 2000 níveis) |
| `collector_telnet` | 14 passaram | `TARANTULA_TEST_LAB_TELNET=1`: as 3 personas Telnet servem o mesmo roteiro das fixtures; senha errada |
| `jobs_e2e` | 27 passaram, **0 ignorados** | as partes de laboratório (coleta SSH e REST de ponta a ponta com SERVER em processo) deixaram de ser puladas |
| `schedule_e2e` | 9 passaram, 1 PULADO | o pulado **não é do laboratório**: `no zone changes its clock in the next 40 days` (depende do calendário) |
| `storage_guard` | 15 passaram, 1 PULADO no Windows | o pulado é o ENOSPC físico; ver 2.1 |
| `collector_snmp_real` | IMPEDIDA no Windows | ver 2.2 |

### 2.1 ENOSPC físico em Linux (volume pequeno)

O `verificar.py` não define `TARANTULA_TEST_SMALL_VOLUME`. Rodado no contêiner Rust com tmpfs de 16 MiB e **volume de cache próprio** `tarantula_lablab_target` (nunca `tarantula-linux-target`):

```
podman run --rm -i --pull=never --network none --name tarantula_lablab_smallvol -v <registro de crates>:/host-registry:ro \
  -v tarantula_lablab_target:/tmp/target --tmpfs /tmp/small:rw,size=16m -e TARANTULA_TEST_SMALL_VOLUME=/tmp/small \
  docker.io/library/rust:1.97.1-bookworm sh -c '<SETUP de tools/podman_rust.py> cargo test -p tarantula-agent --offline --locked --test storage_guard --test artifacts -- --nocapture --test-threads=1'
```

Resultado: `artifacts` **7 passed** (inclui `a_physically_full_disk_is_a_clean_refusal`), `storage_guard` **15 passed** (inclui `physical_enospc_releases_the_reserve_keeps_pending_and_recovers`). Prova o ENOSPC físico do AGENT em Linux (E2, tmpfs), não em Windows e não em disco real do equipamento.

### 2.2 `collector_snmp_real` contra as personas SNMP (rede interna)

O UDP publicado não alcança o host Windows; o teste roda no contêiner Rust **dentro de `tarantula-sim-net`** (procedimento de `docs/desenvolvimento/agent-snmp.md`, com a persona no lugar do `snmpd` ad hoc; o alvo é o IP da persona na rede interna, a comunidade/credencial v3 vem de `.local/lab-sim`, passadas por `--env-file` apagado ao fim):

- `snmp-v2c` (Net-SNMP, sysObjectID `1.3.6.1.4.1.9.1.2290`): `real_snmpd_v2c` **ok** (`executado`).
- `snmp-v3` (authPriv SHA/AES): `real_snmpd_v3_auth_priv_sha1_aes` **ok** (`executado`) e `real_snmpd_v3_wrong_password_is_rejected` **ok**; `real_snmpd_v3_auth_priv_sha256_aes` **NÃO executado** (a persona só tem SHA-1; sem a variável o teste passa vazio e imprimiu `NAO executado`).
- Rodar `collector_snmp_real` assim **não** é o que o `verificar.py` roda (ele a classifica como IMPEDIDA neste host): continua impedida no `verificar`.

## 3. Aceite de laboratório de 13/11/2026: o que foi acrescentado e executado

Dois arquivos de teste novos (aditivos; nenhum código de produto foi alterado; **fora da lista de propriedade do briefing, devolvidos ao Gerente para decidir** se ficam): `Tarantula-AGENT/tests/lab_accept_t11.rs` (8 testes, entram no `verificar.py` como suíte de laboratório) e `Tarantula-AGENT/tests/lab_lldp_t11.rs` (1 teste `#[ignore]`, roda só na rede interna). Reutilizam `terminal_support`, `ssh_support` e `discovery_support`; o AGENT é o código de produto (`Hub`/`Terminal`, `discovery::run`, `port_check`, `SshTransport`, `TelnetTransport`, `neighbors::read`).

**Persona com PTY.** As personas SSH padrão têm `PermitTTY no` (LAB-SIMULADORES §8: "sessão por pipe"), então nenhuma delas oferece um PTY ao terminal. Sem alterar `tools/lab-sim` (e sem reconstruir a imagem, que exigiria `apt`), foi criada uma persona ad hoc **`tarantula_lablab_ssh_pty`**: a mesma imagem, a mesma fixture (`cisco-ios`), os mesmos segredos, mais o `sshd_config.base` com `PermitTTY yes` montado por cima (uma única linha diferente):

```
podman run -d --pull=never --name tarantula_lablab_ssh_pty --label tarantula.lab=lablab --network tarantula-sim-net \
  -p 127.0.0.1:16238:22 -e TSIM_ROLE=ssh -e TSIM_FIXTURE=cisco-ios -e TSIM_SSH_PROFILE=modern \
  -v <repo>/.local/lab-sim/sim/ssh-cisco-ios:/run/tsim:ro -v <repo>/docs/desenvolvimento/lab-sim/fixtures:/opt/tsim/fixtures:ro \
  -v <repo>/.local/lablab/sshd_config.base:/etc/tsim/ssh/sshd_config.base:ro localhost/tarantula-sim-debian:1
```

(`sshd_config.base` copiado de `images/debian/ssh/` com `PermitTTY yes`.) O `sshd` registra `Starting session: forced-command ... on pts/0` (PTY real) a cada sessão aberta pelo AGENT.

Comando dos testes novos (Windows): `python -X utf8 tools/verificar.py run --suites lab_accept_t11`, com a persona de PTY no ar em `127.0.0.1:16238` (`TARANTULA_LAB_SSH_PTY_PORT` muda a porta; sem a persona os testes de terminal **pulam**, e com `TARANTULA_TEST_REQUIRE_LAB=1` falham).

| Cenário (05-T11) | O que foi executado contra a persona | Resultado | Nível |
|---|---|---|---|
| D (terminal somente leitura, persona SSH com PTY) | `the_terminal_opens_a_pty_on_a_real_sshd_persona_and_relays_a_read_only_command`: o `Hub`/`Terminal` do AGENT abre a sessão com o pacote assinado e a credencial do cofre; o prompt `SIM-IOS-01>` chega; `show version` devolve o texto da fixture (`SIM-IOS-01 uptime is`); **exatamente 1** autenticação por senha no `sshd`; a senha não aparece em quadro nem no log do AGENT | passou | E3 |
| D (persona sem PTY) | `a_persona_without_pty_ends_the_open_with_a_closed_code_and_the_agent_stays_clean`: persona padrão (`PermitTTY no`) autentica (1 senha) e recusa o `pty-req`; a abertura fecha com código fechado `device_unreachable`, 0 sessões vivas | passou | E3 |
| host key divergente | `a_divergent_host_key_is_refused_before_the_password_leaves_the_agent`: controle (chave certa) abre; chave divergente => `host_key_unapproved` e **nenhuma** linha de senha no `sshd` | passou | E3 |
| queda de persona e reinício | `the_persona_going_down_closes_the_session_and_a_restart_changes_the_host_key`: `podman stop` no meio da sessão => `device_closed`, sessão removida; persona parada => `device_unreachable`; ao voltar (chaves de host regeneradas a cada início) a impressão digital antes aprovada => `host_key_unapproved` sem senha enviada; aprovando a nova, abre | passou | E3 |
| D (modo `write`, Telnet, credencial) | `write_mode_and_telnet_are_refused_by_the_gate_and_the_persona_never_sees_a_password`: `mode_unsupported`, `transport_not_allowed` (o terminal do AGENT é só SSH) e credencial fora da lista de leitura recusada; nenhuma senha chegou à persona | passou | E3 |
| Telnet desligado por padrão e por organização/ativo | `telnet_stays_off_until_the_organization_and_the_asset_both_enable_it`: com as 3 combinações incompletas `telnet_not_allowed`, sem aviso de sessão em claro; com as duas chaves a persona Telnet (16323) atende e o AGENT registra o aviso | passou | E3 |
| descoberta (A) | `discovery_finds_the_live_personas_by_tcp_and_reads_the_real_ssh_banner`: escopo `127.0.0.0/24` (sem 127.0.0.2), `discovery::run` com a rede real do AGENT acha 127.0.0.1 com as portas das 3 personas abertas e **sem** a fechada; o banner SSH real é `SSH-2.0-OpenSSH_9.2...`; a persona Telnet abre | passou | E3 |
| port-check (B) | `the_port_check_reports_open_and_closed_against_the_personas`: `open`, `open`, `open`, `closed` (16230, 16323, 16443, 16999); o mesmo pedido para 127.0.0.2 (excluído) é recusado em `admit` | passou | E3 |
| topologia (C), leitura LLDP | `lab_lldp_t11` na rede interna: o `snmpd` serve os dois vizinhos (`SIM-CORE-01`, `SIM-SRV-01`), mas a persona **não publica** `lldpRemChassisIdSubtype`/`lldpRemPortIdSubtype`; `neighbors::read` do AGENT **não inventa** o subtipo: 0 vizinhos, `skipped = 2`, `complete = false` (fail-closed visível); o relatório passa pelo parser do SERVER | passou (comportamento fail-closed) | E3 |
| A/B/C/D (restante) | provas determinísticas do AGENT/SERVER já registradas (E2): escopo, taxa/teto, grants, ticket, revogação, limites, gravação, saída hostil | **não reexecutadas aqui** | E2 |

`lab_accept_t11`: 8 testes (os 7 primeiros do terminal/descoberta/port-check e o do Telnet), todos com `REQUIRE_LAB`; resultado final na seção 5.

## 4. O que NÃO foi provado (lacunas exatas)

1. **Terminal ponta a ponta com SERVER real + AGENT real + persona: NÃO executado.** Peças que faltam, todas verificadas no código: (a) o AGENT de produção usa `TargetPolicy::production()`, que nega `127.0.0.0/8`, e as personas só são alcançáveis por loopback publicado (Windows) ou por `tarantula-sim-net` (`--internal`, não roteável pelo host); portanto o binário `tarantula-agent` do host não alcança nenhuma persona, e a política de laboratório existe só com `cfg(test)`/feature `diagnostics` (fora do binário); (b) um AGENT Linux **dentro** de `tarantula-sim-net` precisaria de um SERVER alcançável por essa rede, PKI/mTLS, `enroll`, entrega do pacote com a chave de host aprovada e da credencial de leitura de terminal, `Origin`/`public_url` e um cliente WebSocket: nada disso existe como roteiro de laboratório. O que se provou foi a metade AGENT↔persona (seção 3) com a autorização assinada por um SERVER de teste (`terminal_support`); a metade SERVER↔AGENT por gRPC/mTLS com terminal aberto continua sem prova (dívida (a) da T8).
2. **Telnet no terminal:** o terminal do AGENT é só SSH (`transport_not_allowed`); o cenário D11 do contrato (abrir Telnet com as duas chaves) **não existe** nesta entrega.
3. **[Fechado na LAB2, ver [laboratorio-2-13-11-2026](laboratorio-2-13-11-2026.md): a persona passou a publicar as colunas 4 e 6 e a topologia positiva e o par bilateral foram provados em E3; o texto abaixo é o estado da LAB.]** **Topologia positiva por persona:** a persona não publica os subtipos da `lldpRemTable`; o caminho "vizinho canônico a partir de persona" **não** está provado (só o fail-closed). Corrigir é mudança no laboratório (`personas/snmp_passpersist.py`, que muda o hash e exige reconstruir a imagem com `apt`, rede externa): **não feito**. Também não há LLDP bilateral (A vê B e B vê A, conflito, troca de porta): essas provas continuam só no SERVER (E2).
4. **SNMP de descoberta (A10) e SNMP pelo host:** o UDP publicado não alcança o Windows; só a rede interna (item 2.2). O motor do AGENT ainda não executa SNMP pelo job de coleta (a matriz diz isso).
5. **ICMP (A9), `filtered`/`unreachable` (B2), rede L6 com centenas de personas leves, frota de AGENTs e relógio injetável:** não existem no laboratório (as "extensões necessárias" da T11 continuam pendentes); descoberta/port-check só provaram TCP em loopback.
6. **[Fechado em parte na LAB2: persona de ESCRITA de laboratório (rótulo `lab`) e o AGENT inteiro contra ela, em E3; o ponta a ponta com SERVER real continua sem prova. Ver [laboratorio-2-13-11-2026](laboratorio-2-13-11-2026.md); o texto abaixo é o estado da LAB.]** **Escrita em equipamento (OND-04):** as personas **não têm** mutação de configuração nem `write memory` (README do lab-sim); `change.apply`/`restore` contra persona (o "E3 com persona de escrita (T15)" da OND-04) **não foi possível** e não foi simulado. As provas de escrita continuam com dispositivo em processo (E2).
7. **Paginação das personas (SUPERADO em 14/11/2026, FIX7 e 07-T15a):** a casca `PagerShim` saiu; as 26 entradas elegíveis a `validated_simulator` (antes 19) estão em `Tarantula-SERVER/models/maturity.json`, conferidas por teste contra o relatório E3 (ver `docs/arquitetura/ond07/07-T15a-catalogo.md`). Texto original: várias personas paginavam por casca de teste e ficavam marcadas `adaptação`.
8. **Fixtures sintéticas** (Aruba, Huawei e demais): não foram conferidas contra a documentação oficial; nada aqui é E4/E5 nem prova de firmware real. Cobertura de qualquer fabricante fora da tabela continua E0.
9. **Isolamento da rede `--internal`:** o laboratório continua sem teste próprio de "sem rota para fora" (README do lab-sim).
10. As suítes E2 de SERVER (banco) não foram reexecutadas nesta trilha (só as de laboratório).

## 5. Resultado final das suítes (com os testes novos)

```
python -X utf8 tools/verificar.py run --suites catalog_lab,collector_rest_lab,collector_ssh_lab,collector_snmp_real,collector_telnet,jobs_e2e,schedule_e2e,storage_guard,lab_accept_t11,lab_lldp_t11
[           ok] fmt                                    4.5s
[           ok] clippy(agent)                          0.7s
[           ok] agent/compartilhado(9)                72.9s  passou 87 falhou 0 ignorado 1
RESUMO: VERDE COM RESSALVAS | passou 87, falhou 0, ignorado 1 | puladas 2 em 2 suíte(s) | impedidas 1 | 84s
  PULADA agent/schedule_e2e x1: no zone changes its clock in the next 40 days
  PULADA agent/storage_guard x1: TARANTULA_TEST_SMALL_VOLUME not set
  IMPEDIDA agent/collector_snmp_real: exige o snmpd do laboratório pela rede interna do Podman (agent-snmp.md); o UDP publicado não alcança o host Windows
```

Por suíte: `catalog_lab` 1, `collector_rest_lab` 4, `collector_ssh_lab` 9, `collector_telnet` 14, `jobs_e2e` 27, `lab_accept_t11` 8, `schedule_e2e` 9, `storage_guard` 15, `lab_lldp_t11` 1 ignorado (`#[ignore]` de propósito: só roda na rede interna, ver 2.2 e 3). **Falha real de produto: nenhuma.** Também rodados e aprovados: `cargo fmt --all` e `cargo clippy -p tarantula-agent --test lab_accept_t11 --test lab_lldp_t11 --offline -- -D warnings` limpos; o `verificar.py` roda fmt e clippy do AGENT inteiro (`ok`). Os testes novos **não passaram por mutação** (não mudam código de produto; herdam as mutações já provadas das proteções que exercitam).

O achado de laboratório (não de produto): a persona SNMP não publica `lldpRemChassisIdSubtype` (coluna 4) nem `lldpRemPortIdSubtype` (coluna 6) (`personas/snmp_passpersist.py:39-42`, só as colunas 5, 7, 8 e 9). O AGENT se comporta como projetado (não inventa subtipo). Hipótese de correção, para o Gerente decidir: publicar as colunas 4 e 6 na persona (e a fixture `snmp/lldp.json`), o que muda o hash de `personas/` e obriga reconstruir a imagem (`apt`, rede externa).

## 6. Limpeza e estado final

Feito ao fim da trilha:

- `podman rm -f tarantula_lablab_ssh_pty`; `podman volume rm tarantula_lablab_target` (o volume de cache do Rust Linux criado aqui; nunca se tocou `tarantula-linux-target`).
- `python -X utf8 -B docs/desenvolvimento/lab-sim/lab_sim.py down --purge`: removeu os 21 contêineres `tarantula-sim-*`, a rede `tarantula-sim-net`, o volume `tarantula-sim-nats-data` e `.local/lab-sim` desta árvore (PKI e segredos de teste). A imagem `localhost/tarantula-sim-debian:1` foi **mantida** (já existia; sem `--images`). Os contêineres `tarantula-sim-*` de antes da trilha (parados) foram recriados na subida e removidos agora; `lab_sim.py up --telnet` recria tudo.
- Conferido depois: `podman ps -a` só lista `tarantula-ond01-visual-postgres` (parado há 3 dias, como antes), `tarantula_vfy_pg` e `tarantula_vfy_nats` (do `verificar.py`, no ar); os volumes `tarantula-ond00-*`, `tarantula-linux-target`, `tarantula-ond01-visual-pgdata` e `tarantula_vfy_pgdata`, as redes `tarantula-ond00-*` e as imagens não foram tocados. `tarantula_lab` e `down.ps1` não foram usados.
- `python -X utf8 tools/verificar.py status`: `laboratório de personas: fora do ar - personas paradas (portas [16230, 16231, 16232, 16233, 16443])`, o mesmo estado do início (coerente: o laboratório está desligado).
- **Impedido:** apagar o diretório `.local/lablab` desta árvore foi negado pelo classificador do ambiente e não foi contornado. Ele guarda só `sshd_config.base` (cópia de `images/debian/ssh/sshd_config.base` com `PermitTTY yes`; sem segredo; fica em `.local/`, ignorado pelo Git). O responsável pode removê-lo.

## 7. Como repetir

1. `python -X utf8 -B docs/desenvolvimento/lab-sim/lab_sim.py up --telnet` e `... smoke-sim`.
2. Persona com PTY (seção 3), só para os testes de terminal.
3. `CARGO_TARGET_DIR=C:/tarantula-target-<slot> python -X utf8 tools/verificar.py run --suites catalog_lab,collector_rest_lab,collector_ssh_lab,collector_telnet,jobs_e2e,schedule_e2e,storage_guard,lab_accept_t11`.
4. `lab_lldp_t11` e `collector_snmp_real`: contêiner Rust em `tarantula-sim-net` (volume de cache próprio, `--env-file` com o alvo e as credenciais lidos de `.local/lab-sim`), `-- --ignored` para o primeiro.
5. `python -X utf8 docs/desenvolvimento/lab-sim/run_model_evidence.py` e `python -X utf8 tools/check_docs.py --gerar` para a matriz.
6. `python -X utf8 -B docs/desenvolvimento/lab-sim/lab_sim.py down --purge` ao fim.
