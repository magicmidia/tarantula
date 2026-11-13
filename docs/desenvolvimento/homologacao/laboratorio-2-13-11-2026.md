# Laboratório de personas, segunda trilha (LAB2, 13/11/2026)

Trilha `LAB2`, slot de build `e3`. Continua [laboratorio-13-11-2026](laboratorio-13-11-2026.md) (LAB) e fecha o que dava para fechar das três lacunas daquela seção 5: (A) o "E3 com persona de escrita" da OND-04, (B) a topologia positiva e bilateral por persona e (C) o ponta a ponta com SERVER real, AGENT real e persona. Tudo é **E3** ("validado em simulador"): somente loopback e a rede Podman `--internal`; nenhum equipamento real, nenhuma rede real; **simulador não certifica suporte** e a persona de escrita **não é equipamento de fabricante** (DEC-016/113). Os números abaixo vêm da saída literal dos comandos, na data acima.

**Resumo honesto.** A e B foram feitos e provados. C **não foi feito**: faltam peças que esta trilha não podia criar sem tocar código de produto ou montar um roteiro novo do tamanho de uma onda (seção 4). Nada aqui é "ponta a ponta com SERVER real".

## 1. Ambiente

| Item | Valor |
|---|---|
| Host | Windows 11 Pro 10.0.26300; Python 3.13.0; rustc/cargo 1.97.1; Podman 6.1.0 sobre WSL2 |
| Imagem das personas | `localhost/tarantula-sim-debian:1`, **reconstruída** (o hash de `personas/` + `images/debian/` mudou): ID `1759d7c8246e`, rótulo `tarantula.sim.src` `b99685c32785cc87` (a da LAB era `7ba121d89f41`). A camada `apt` veio do **cache local** do Podman (`podman history`: criada há 2 semanas): **nenhuma rede foi usada**, nem para o `apt` |
| L2 | NATS 2.15.1, toxiproxy 2.12.0 (imagens locais) |
| Slot de build | `CARGO_TARGET_DIR=C:/tarantula-target-e3` em todo `cargo` e `verificar.py` |
| Recursos novos desta trilha | personas do próprio laboratório (`tarantula-sim-*`, removidas por `lab_sim.py down --purge`); volume de cache do Rust Linux `tarantula_lablab2_target` e contêiner efêmero `tarantula_lablab2_lldp` (ambos removidos ao fim); segredos só em `.local/` (ignorado) |

## 2. A. Persona de escrita (E3 com persona de escrita, OND-04 T15)

**O que existe agora** (`docs/desenvolvimento/lab-sim`):

- `fixtures/lab-write-ios/` e `personas/engine.py`: persona **`lab-write-ios`** (rótulo `lab`; privilégio 15, entra em `#`) com `configure terminal`, `vlan N` (1 a 4094), `name X`, `exit`, `end`, `show running-config` e `show version`. **Muta um estado em memória** e `show running-config` o mostra depois (o estado é acrescentado antes do `end` final). Comando inválido recebe o padrão de erro do manifest (`% Invalid input detected at '^' marker.`, `% Incomplete command.`). VLANs reservadas (`reserved_vlans`: 1, 1002 a 1005) são recusadas pela persona **mesmo dentro do intervalo que o modelo aceita**: a rejeição que só o equipamento conhece. `drop_after_apply` (`vlan 4090`) **aplica e fecha a conexão sem responder** (estado incerto). Telnet: o estado vive na memória do processo (várias sessões); SSH: um processo por sessão, então o mesmo estado vai para `/tmp/tsim-state-lab-write-ios.json` dentro do contêiner.
- Personas de lab_sim: `tarantula-sim-telnet-lab-write` (16326, só com `--telnet`), `tarantula-sim-ssh-lab-write` (16240) e `tarantula-sim-ssh-lab-pty` (16238; a persona de PTY da LAB, antes ad hoc, agora oficial via `TSIM_SSH_PTY=1`).
- `models/lab.write-ios.telnet.json` e `lab.write-ios.ssh.json`: **MODELO DE LABORATÓRIO** (título começa com `LAB:`; `family: lab-write-ios`; vendor "Laboratorio Tarantula"), **fora do catálogo de produção**, com `error_patterns` e `prompt` na ação `set_vlan`. Nenhum modelo do catálogo declara `error_patterns` (07-T16): este é o mínimo para provar a escrita sem afirmar compatibilidade de fabricante.
- `Tarantula-AGENT/tests/lab_write_t15.rs` (7 testes, nome do arquivo novo `lab_*.rs`) e `.config/nextest.toml` (o binário entra no grupo `lab-serial`: precisa de ordem, como `lab_accept_t11`).

**O que o teste usa de produto** (nenhum código de produto foi alterado): o `JobSync` real com a porta `write_gate`, o pacote assinado instalado, o cofre local com a **senha real da persona** (lida de `.local/lab-sim`, nunca impressa), o SQLite por organização, os conectores Telnet e SSH de verdade; a autorização de escrita é assinada pelo "SERVER" de teste (`change_support::AuthSpec`, mesma chave/rótulo de domínio do produto). Cada teste reinicia a persona antes (estado conhecido, repetível) e a **leitura de volta é independente**: uma sessão nova do conector lê a persona e o hash dela tem de ser o `post_sha256` que o AGENT relatou.

| Cenário (cada um com controle positivo no mesmo teste) | Resultado contra a persona real |
|---|---|
| Comparar o estado esperado **antes** de aplicar, aplicar, ler de volta (Telnet) | VLAN 100 aplicada: `Applied`, 4 de 4 comandos, `base_sha256` = hash lido antes; leitura independente mostra `vlan 100 / name USUARIOS-LAB`, `post_sha256` = hash dessa leitura; senha ausente do relatório, do estado local e do log; mesma mudança reentregue não recomeça |
| Rejeição pelo equipamento | VLAN 1002 (aceita pelo modelo, recusada pela persona): `Partial`, `first_failed_index = 1`, 2 tentados e 1 confirmado, **o `name` e o `end` nunca saíram**, estado da persona idêntico ao de antes; controle: a VLAN 1006 aplica na mesma persona |
| Base mudou entre a avaliação e a aplicação | outra mudança válida altera a persona; a mudança avaliada na base velha é `Refused(precondition_failed)`, 0 comandos tentados, persona intacta; controle: com a base nova aplica |
| Autorização vencida e autorização assinada por outra chave | `Refused(expired)` e `Refused(not_authorized)`, 0 comandos, persona intacta; controle: a válida aplica |
| Queda no meio (estado incerto) | a persona **aplica `vlan 4090` e fecha a conexão**: `Uncertain` (nunca `Rejected`), 2 tentados e 1 confirmado; leitura nova mostra `vlan 4090 / name VLAN4090` (aplicou) e **sem** o nome pedido (o comando seguinte jamais foi reenviado); a reentrega não recomeça |
| Host key divergente e aprovada (SSH) | chave aprovada: VLAN 110 aplicada e lida de volta pela sessão SSH nova; a persona reinicia (chaves regeneradas): a mudança com a aprovação antiga é `Refused(host_key_changed)`, 0 comandos e o estado da persona não muda; controle: aprovando a chave nova (outro AGENT) a mudança aplica e o estado anterior sobrevive |
| O modelo `lab` e o catálogo | a regra do SERVER (`changes::writable_by_model`, a mesma de produção) aceita `set_vlan` do modelo `lab` e continua recusando toda ação dos modelos do catálogo que compilam planos |

Autorizações, grant, confirmação humana e auditoria do SERVER **não** entram nesses sete testes (são do SERVER, seção 4).

## 3. B. LLDP positivo e bilateral

`personas/snmp_passpersist.py` passou a publicar as colunas **4** (`lldpRemChassisIdSubtype`) e **6** (`lldpRemPortIdSubtype`) da `lldpRemTable` (antes só 5, 7, 8 e 9). O `pass_persist` só serve texto, então o identificador é texto e o subtipo é `local` (7) para o chassi e `interfaceName` (5) para a porta (a fixture pode mudar o subtipo com `chassisIdSubtype`/`portIdSubtype`); o subtipo `macAddress` com seis octetos **não** é servido. Novas personas `tarantula-sim-snmp-lldp-a-v2c` (16167) e `-b-v2c` (16168), com as fixtures `snmp-lldp-a`/`snmp-lldp-b` (A vê B e B vê A).

`Tarantula-AGENT/tests/lab_lldp_t11.rs` (reescrito: o teste da LAB fixava o fail-closed da persona antiga), rodado no contêiner Rust **dentro de `tarantula-sim-net`** (o UDP publicado não alcança o host Windows):

```
test the_persona_lldp_table_with_subtypes_yields_canonical_neighbors ... vizinhos canonicos: 2   ok
test two_personas_that_see_each_other_produce_the_two_sides_of_a_bilateral_link ... ok
test a_persona_that_does_not_answer_is_a_failure_never_an_empty_neighbor_list ... ok
test result: ok. 3 passed; 0 failed; 0 ignored; 0 measured; 0 filtered out; finished in 4.15s
```

- Persona `snmp-v2c`: 2 vizinhos canônicos (`SIM-CORE-01` e `SIM-SRV-01`, chassi `0000.5e00.5399` / `0000.5e00.5400`, subtipo `local`, porta `Gi0/1` / `eth1`), `skipped = 0`, `complete = true`; o relatório passa pelo parser do SERVER. Na LAB eram 0 vizinhos, `skipped = 2`, `complete = false`.
- Par A/B: A diz ver `LAB-LLDP-B`, B diz ver `LAB-LLDP-A`, mesma porta; as duas observações passam pelo parser do SERVER como relatórios de dois ativos distintos.
- Controle negativo: comunidade errada **falha** o job (`Err`), nunca vira "sem vizinhos".
- **Limite:** a confiança `high` do enlace no grafo (vínculo vizinho↔ativo, só com as duas pontas) é regra do SERVER **com banco** (E2) e **não foi reexecutada** com dados de persona. O que se provou foi que o AGENT produz, a partir de duas personas reais, as **duas** observações que essa regra exige.

## 4. C. Ponta a ponta (SERVER real + AGENT real + persona): NÃO FEITO

> **Atualização (trilha E2ELAB, 13/11/2026):** as cinco lacunas abaixo foram fechadas por [e2e-linux-lab-13-11-2026](e2e-linux-lab-13-11-2026.md) (SERVER e AGENT reais em Linux, rede interna, mTLS e inscrição reais, NTS de laboratório, cenários de coleta, escrita, terminal, offline e backup; E3). O texto desta seção fica como registro do que faltava naquele dia.

Não houve tentativa de subir SERVER/AGENT em contêineres: a leitura do código mostrou, antes de gastar a trilha, que faltam peças que não existem como roteiro (e que esta trilha não podia criar sem código de produto fora da propriedade). **Nenhum sucesso é presumido.** O que falta, exatamente:

1. **Imagens/binários Linux do SERVER e do AGENT:** `podman images` não tem nenhuma; `tools/package_oci.py build` (estágio `builder` de `packaging/oci/server/Containerfile`, compilação offline com o registro de crates do host) as produz, mas **não foi executado** aqui. O AGENT Linux também não tem imagem própria (`packaging/oci/` só tem `server`, `web` e `compose`).
2. **REST do SERVER só em loopback** (`server_bind` em `Tarantula-SERVER/src/server_config.rs:179-184`, regra `not_loopback`): dentro de um contêiner o REST não é alcançável pelo host nem por outro contêiner; um cliente de teste (WebSocket do terminal, Python da API) teria de rodar no mesmo espaço de rede do SERVER. O canal dos AGENTs (`TARANTULA_AGENT_BIND`, 7443) aceita outro endereço, mas a rede `tarantula-sim-net` é `--internal` e o SERVER teria de estar nela (ou o AGENT em duas redes).
3. **Roteiro de inscrição e de entrega inexistente como laboratório:** PKI gerida do SERVER (`enroll`, âncora, token), pacote de operação assinado e vinculado ao AGENT, **entrega de credencial** (cofre do AGENT) e aprovação de host key pelo SERVER para a persona, mais organização, usuário, ativo, perfil de credencial, publicação do modelo `lab` (`tarantula-server models publish`), grant `change.apply` e confirmação humana. Existem as peças em testes (`enroll_e2e`: `tarantula-agent enroll` contra o SERVER real; `jobs_e2e`: SERVER em processo + `JobSync`), mas com **equipamento em processo** e a infraestrutura privada de cada arquivo (`World` do `jobs_e2e` não é importável).
4. **O AGENT de produção e a persona:** o binário usa `ScopePolicy::production()` (nega 127.0.0.0/8) para descoberta/port-check/terminal, e as personas só são alcançáveis por loopback publicado (host) ou por `tarantula-sim-net` (contêiner). Um AGENT Linux **dentro** de `tarantula-sim-net` alcança as personas pelo IP interno, mas precisa dos itens 1 a 3.
5. **Cliente WebSocket do terminal** contra o relé do SERVER: não existe como roteiro de laboratório (o WebSocket é provado no arame e no navegador em testes do SERVER, com AGENT simulado).

Consequência para os cenários pedidos: (i) coleta por job contra persona **com SERVER real**, (ii) grant, autorização assinada com a chave de pacotes emitida pelo SERVER, entrega, aplicação, leitura de volta e **auditoria**, e a rejeição sem grant/vencida **pelo SERVER**, e (iii) terminal somente leitura aberto pelo WebSocket **não foram provados**. O que existe é a metade AGENT↔persona (seção 2) e o terminal do AGENT↔persona com PTY (LAB), cada uma com o "SERVER" de teste que assina. Proposta para o Gerente: uma trilha própria (`E2E-LAB`) que construa as imagens com `package_oci.py`, suba SERVER+PostgreSQL+AGENT numa rede de laboratório com o SERVER também em `tarantula-sim-net`, e reaproveite o roteiro de `Tarantula-SERVER/tools/accept_ond06.py` (que já sobe um SERVER real com banco próprio e faz o bootstrap do administrador) para o lado REST.

## 5. Resultados

**Persona (sem contêiner):** `python -X utf8 -B docs/desenvolvimento/lab-sim/test_engine.py` => `Ran 33 tests ... OK` (eram 23: 10 novos da persona de escrita e da `lldpRemTable`).

**Subida e fumaça:** `lab_sim.py up --telnet` (26 contêineres no ar) e `lab_sim.py smoke-sim` => `RESULTADO: 103 aprovadas, 0 falhas, 3 não executadas (de 106)` (as 3 são o SNMP v2c lido pelo host, como na LAB; o isolamento das personas novas foi conferido: portas só em `127.0.0.1`).

**Evidência do catálogo refeita** com a imagem nova (`run_model_evidence.py`, `evidence/20261113T201434Z-catalogo.json`): validação do catálogo `14 passed`, motor do AGENT `1 passed`, `execuções: 59 aprovadas, 0 falhas, 0 não executadas`. `python -X utf8 tools/check_docs.py --gerar` só trocou a linha de fonte da matriz (a tabela de 34 linhas ficou idêntica) e `python -X utf8 tools/check_docs.py` => `check_docs: 9 arquivo(s); 0 violação(ões)`.

**Suítes de laboratório** (laboratório no ar com `--telnet`; o primeiro `run` achou 3 falhas e 1 erro de clippy, ambos meus, descritos adiante, e foi repetido):

```
python -X utf8 tools/verificar.py run --suites catalog_lab,collector_rest_lab,collector_ssh_lab,collector_snmp_real,collector_telnet,jobs_e2e,schedule_e2e,storage_guard,lab_accept_t11,lab_lldp_t11,lab_write_t15
[           ok] fmt                                    4.1s
[           ok] clippy(agent)                          0.7s
[           ok] agent/compartilhado(10)              125.5s  passou 94 falhou 0 ignorado 3
RESUMO: VERDE COM RESSALVAS | passou 94, falhou 0, ignorado 3 | puladas 2 em 2 suíte(s) | impedidas 1 | 136s
  PULADA agent/schedule_e2e x1: no zone changes its clock in the next 40 days
  PULADA agent/storage_guard x1: TARANTULA_TEST_SMALL_VOLUME not set
  IMPEDIDA agent/collector_snmp_real: exige o snmpd do laboratório pela rede interna do Podman (agent-snmp.md); o UDP publicado não alcança o host Windows
```

Por suíte: `catalog_lab` 1, `collector_rest_lab` 4, `collector_ssh_lab` 9, `collector_telnet` 14, `jobs_e2e` 27, `lab_accept_t11` 8, `schedule_e2e` 9, `storage_guard` 15, **`lab_write_t15` 7 (novo)**; `lab_lldp_t11` 3 `#[ignore]` de propósito (rodam só na rede interna, seção 3). 87 + 7 = 94. As puladas e a impedida são as mesmas da LAB (calendário; ENOSPC físico; UDP pelo host).

**O primeiro `run` do mesmo dia** (`RESUMO: FALHOU | passou 91, falhou 3`) acusou duas coisas **minhas**, corrigidas: (1) `clippy` em `lab_write_t15.rs:325` (`let` devolvido em seguida); (2) 3 testes de terminal de `lab_accept_t11` falharam porque a persona de PTY deixou de ser o contêiner ad hoc `tarantula_lablab_ssh_pty` (que usava os segredos do `ssh-cisco-ios`) e virou `tarantula-sim-ssh-lab-pty`, com segredos próprios e outro nome de contêiner para o log do `sshd`; o teste passou a ler os segredos e o log da persona certa (a persona padrão `ssh-cisco-ios` segue usada pelo teste de "sem PTY"). Não foi falha de produto.

**LLDP na rede interna** (contêiner Rust, `--network tarantula-sim-net`, volume de cache `tarantula_lablab2_target`): `test result: ok. 3 passed; 0 failed; 0 ignored` (seção 3). Primeira tentativa: `Error: cannot set multiple networks without bridge network mode, selected mode none` (o `podman_rust.run` fixa `--network none`); o script de laboratório monta o `podman run` próprio com a rede interna.

**Fmt e clippy:** `cargo fmt --all` e `cargo clippy -p tarantula-agent --test lab_write_t15 --test lab_accept_t11 --test lab_lldp_t11 --offline -- -D warnings` limpos; o `verificar.py` roda fmt e clippy do AGENT inteiro (`ok`). `python -X utf8 tools/verificar.py selftest` => `selftest: 31/31 verificações`.

**Imagem:** `localhost/tarantula-sim-debian:1`, ID `1759d7c8246e`, rótulo `tarantula.sim.src` `b99685c32785cc87` (igual ao `lab_sim.src_hash()` do estado final; a imagem da LAB era `7ba121d89f41`).

## 6. Mutações

Mutações de **produto** (quebrar uma proteção por vez, rodar o teste de laboratório contra a persona real, restaurar por `git checkout` e conferir por hash; nenhum arquivo de produto ficou alterado):

| # | Mutação | Teste | Resultado |
|---|---|---|---|
| M1 | `change_executor.rs`: não comparar a base (`base != job.expected_base` desligado) | `a_base_that_changed_since...` | **morta** |
| M2 | `change_executor.rs`: `error_patterns` nunca casam | `the_persona_rejecting...` | **morta** |
| M3 | `change_executor.rs`: queda da sessão vira `rejected` em vez de `uncertain` | `a_drop_in_the_middle...` | **morta** |
| M4 | `host_keys.rs`: chave de host trocada aceita (`reject: None`) | `a_write_over_ssh...` | **morta** (a mudança com a chave velha **aplicou** na persona: `vlan 111 CHAVE-TROCADA` ficou no estado, o que também mostrou que o teste precisava reiniciar a persona a cada execução e passou a fazê-lo) |
| M5 | `write_gate.rs`: `Validity::Expired` não recusa (só essa camada) | `an_expired_or_foreign...` | **SOBREVIVEU**: a validade de `valid_until` é julgada em três camadas independentes (`write_gate::decide`, `jobs/change.rs` logo antes do início e `change_executor::run` antes da intenção) |
| M6 | M5 + as outras duas camadas juntas | `an_expired_or_foreign...` | **morta**: o sobrevivente M5 é redundância deliberada (LICOES 14), não lacuna |

Mutações da **persona** (`test_engine.py`; arquivo restaurado e conferido por hash): P1 a persona não aplica a VLAN, P2 a queda após aplicar desligada, P3 o estado SSH não gravado em arquivo, P4 VLAN reservada aceita, P5 a coluna 6 (`lldpRemPortIdSubtype`) não publicada: **as cinco mortas**. Total: 6 de produto (M1 a M4 mortas, M5 sobrevivente justificado, M6 composta morta) e 5 de laboratório; o limite de 8 do briefing vale para as de segurança de produto (6). Os testes de persona e de LLDP **não** mudam código de produto; herdam as mutações já provadas das proteções que exercitam.

## 7. O que continua NÃO provado

- **Tudo da seção 4** (SERVER real, mTLS real, inscrição real, auditoria real, WebSocket real).
- **A persona de escrita não prova suporte de nenhum fabricante:** o formato é "no estilo IOS" só para exercitar o executor; `error_patterns` por modelo e firmware continuam sendo o risco (um equipamento que aceita e ignora em silêncio é um falso `applied` que só a verificação do SERVER detecta). `restore` segue desligado (04-T5).
- **Escrita por Telnet em produção** (DEC-038) continua desligada por padrão; aqui ela só roda com as duas chaves (organização e ativo) ligadas no pacote do teste.
- **LLDP:** só texto (`local`/`interfaceName`); `macAddress` com octetos, a `lldpLocPortTable` (o nome local da porta cai para `portN`), a tabela de endereços de gestão e o grafo do SERVER com dados de persona não foram exercitados.
- **SNMP pelo host** (UDP não alcança o Windows): o LLDP roda só na rede interna, como `collector_snmp_real`.
- **ICMP, `filtered`/`unreachable`, L6 (centenas de personas), frota de AGENTs, relógio injetável, isolamento `--internal` testado, fixtures sintéticas não conferidas contra a documentação do fabricante, qualquer E4/E5:** inalterados em relação à LAB.

## 8. Limpeza e estado final

Feito ao fim da trilha, na ordem:

- `python -X utf8 -B docs/desenvolvimento/lab-sim/lab_sim.py down --purge`: removeu os 26 contêineres `tarantula-sim-*` (NATS, toxiproxy, 10 SSH, 4 Telnet, 2 REST, 8 SNMP), a rede `tarantula-sim-net`, o volume `tarantula-sim-nats-data` e `.local/lab-sim` desta árvore (PKI e segredos de teste). A imagem `localhost/tarantula-sim-debian:1` foi **mantida** (sem `--images`).
- `podman volume rm tarantula_lablab2_target` (cache do Rust Linux criado aqui); o contêiner `tarantula_lablab2_lldp` era `--rm` e já não existia; o `--env-file` com IPs e comunidades ficou só em `.local/lablab2` e foi apagado ao fim da execução; o diretório vazio foi removido (aqui o `rmdir` não foi negado, ao contrário da LAB).
- Conferido: `podman ps -a` só lista `tarantula-ond01-visual-postgres` (parado), `tarantula_vfy_pg` e `tarantula_vfy_nats` (do `verificar.py`, no ar, não são desta trilha); os volumes `tarantula-ond00-*`, `tarantula-linux-target`, `tarantula-ond01-visual-pgdata` e `tarantula_vfy_pgdata` e as redes `tarantula-ond00-*` seguem intactos. `tarantula_lab`, `down.ps1`, `tarantula-ond01-visual-*`, `tarantula-linux-target`, `tarantula-ond00-*` e `tarantula_vfy_*` **não foram tocados**.
- `python -X utf8 tools/verificar.py status` => `laboratório de personas: fora do ar - personas paradas (portas [16230, 16231, 16232, 16233, 16443])`, o estado do início.
- **Rede:** nenhuma. A reconstrução da imagem usou o cache de camadas do Podman (sem `apt`, sem pull); só houve loopback e a rede interna. A permissão de `apt` do repositório Debian oficial **não foi necessária** e não foi usada.
- O `verificar.py` recompilou os 4 pacotes do projeto em `C:/tarantula-target-e3` ao trocar de árvore (`cargo clean -p`), como previsto.

## 9. Como repetir

1. `python -X utf8 -B docs/desenvolvimento/lab-sim/lab_sim.py up --telnet` (reconstrói a imagem só se `personas/` ou `images/debian/` mudarem).
2. `python -X utf8 -B docs/desenvolvimento/lab-sim/test_engine.py` (33 testes da persona, sem contêiner).
3. `CARGO_TARGET_DIR=C:/tarantula-target-e3 python -X utf8 tools/verificar.py run --suites lab_write_t15,lab_accept_t11,catalog_lab,collector_telnet,collector_ssh_lab` (com `TARANTULA_LAB_SIM_RUNTIME` apontando para `.local/lab-sim`, que o `verificar.py` descobre sozinho).
4. `lab_lldp_t11 -- --ignored` no contêiner Rust dentro de `tarantula-sim-net` (volume de cache próprio, `--env-file` em `.local/` com o IP e a comunidade de cada persona SNMP, apagado ao fim; o script do passo é o de `tools/podman_rust.py` com `--network tarantula-sim-net`).
5. `python -X utf8 docs/desenvolvimento/lab-sim/run_model_evidence.py` e `python -X utf8 tools/check_docs.py --gerar`; depois `python -X utf8 tools/check_docs.py` (0 violações).
6. `python -X utf8 -B docs/desenvolvimento/lab-sim/lab_sim.py down --purge`.
