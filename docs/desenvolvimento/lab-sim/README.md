# Laboratório de simuladores (L1 PKI de teste, L2 NATS/toxiproxy, L3 personas de equipamento)

Infraestrutura de **teste descartável** do roadmap (§4.2; DEC-113; DEC-126). Dados sintéticos, somente
`127.0.0.1`, nenhum acesso à rede real, a ativos reais ou a equipamentos. Não produz evidência E4/E5
(`docs/superpowers/plans/2026-10-22-roadmap-produto-completo.md`, §0.2) e não substitui a matriz de plataformas.
Simulador **não certifica** suporte a equipamento real: o resultado é "validado em simulador", nunca "suportado".
Fixtures (`fixtures/<persona>/`) são texto sintético; ao comparar no Windows, a comparação usa fim de linha LF
(ver LAB-SIMULADORES.md §8.5).
Decisões e resultados do L3: `docs/desenvolvimento/LAB-SIMULADORES.md`.

## Arquivos (versionados em `docs/desenvolvimento/lab-sim/`)

| Arquivo | Função |
|---|---|
| `lab-sim.ps1` | Wrapper PowerShell fino; delega a `lab_sim.py` com `python -X utf8 -B`. |
| `lab_sim.py` | Biblioteca padrão: `up [--telnet]`, `down [--purge] [--images]`, `status`, `pki [--regenerate \| --verify]`, `smoke`, `smoke-sim [--telnet]`, `fault latency\|cut\|restore\|status --proxy NOME [--ms N]`, `evidence [--telnet]`. |
| `smoke_test.py` | Teste de fumaça de NATS/JetStream e toxiproxy (L2). |
| `smoke_sim.py` | Teste de fumaça das personas (SSH, Telnet, REST, SNMP, falhas, isolamento). `--json` para relatório. |
| `run_evidence.py` | Roda `test_engine.py` e `smoke_sim.py --json` e grava `evidence/<UTC>-sim.json` (sem segredos). |
| `test_engine.py` | Autoteste do motor de persona e do IAC do Telnet, sem contêiner. |
| `pki-gen.sh`, `ca.cnf` | PKI de teste gerada dentro de contêiner openssl, sem rede. |
| `images/debian/` | `Containerfile` (imagem única, base e pacotes fixados), `entrypoint.sh`, `ssh/sshd_config.{base,modern,legacy,pubkey}`. |
| `models/` | MODELOS DE LABORATÓRIO (`lab.write-ios.telnet.json`, `lab.write-ios.ssh.json`; rótulo `lab`, **fora do catálogo de produção**, sem afirmar compatibilidade de fabricante) da persona de escrita. |
| `personas/` | `engine.py` (motor de CLI compartilhado por SSH e Telnet; a persona de ESCRITA muta VLANs em memória), `ssh-persona.sh`, `telnet_server.py`, `rest_fortios.py`, `rest_aoscx.py`, `render_snmpd.py`, `snmp_passpersist.py`. |
| `clientes/snmp_v2c_probe.py` | Sonda SNMP v2c (BER próprio, stdlib) executada dentro da rede interna. |
| `fixtures/<persona>/` | Saídas esperadas (manifest JSON + arquivos de texto/JSON). Sintéticas, a partir de documentação pública. |
| `evidence/` | Relatórios JSON das execuções de `run_evidence.py`. |

Segredos de teste ficam em `.local\lab-sim\sim\<persona>\secret.env` (gerados por `lab_sim.py`, ignorados pelo Git;
regra `/.local/`). Chave de cliente de teste em `.local\lab-sim\sim\clients\`. Nada disso entra na imagem.

## Uso (raiz do repositório)

```powershell
powershell -NoProfile -ExecutionPolicy Bypass -File docs\desenvolvimento\lab-sim\lab-sim.ps1 up
powershell -NoProfile -ExecutionPolicy Bypass -File docs\desenvolvimento\lab-sim\lab-sim.ps1 up -Telnet
powershell -NoProfile -ExecutionPolicy Bypass -File docs\desenvolvimento\lab-sim\lab-sim.ps1 smoke
powershell -NoProfile -ExecutionPolicy Bypass -File docs\desenvolvimento\lab-sim\lab-sim.ps1 smoke-sim
powershell -NoProfile -ExecutionPolicy Bypass -File docs\desenvolvimento\lab-sim\lab-sim.ps1 down
```

Equivalente direto: `python -X utf8 -B docs\desenvolvimento\lab-sim\lab_sim.py <comando>`.

- `up` é idempotente: cria o que falta, inicia o que está parado e recria só o que mudou (especificação, código das
  personas ou segredos, medido por hash). Não inicia a máquina Podman (se estiver desligada, para e pede
  `podman machine start`). Constrói a imagem `localhost/tarantula-sim-debian:1` quando ela falta ou quando o código
  de `personas/` ou `images/debian/` muda. Gera a PKI de teste se faltar e usa `podman pull` só para imagens ausentes.
- `up` sem `--telnet` **não sobe Telnet**. Com `--telnet`, sobe as três personas Telnet: `tarantula-sim-telnet-cisco-ios`
  (16323), `tarantula-sim-telnet-aruba-os-switch` (16324) e `tarantula-sim-telnet-huawei-vrp` (16325).
- `down` remove **somente** contêineres, rede e volume com prefixo `tarantula-sim-` e rótulo `tarantula.lab=sim`.
  `--images` remove também as imagens `localhost/tarantula-sim-*`. `--purge` apaga `.local\lab-sim` (PKI e segredos).
  Nunca toca em `tarantula-ond01-visual-*`, `tarantula-ond00-*` nem em outros recursos.
- `fault` altera só os proxies `tsim-*` do toxiproxy (latência, corte, restauração).

## Recursos e portas (somente 127.0.0.1; faixa 16000–16999)

| Persona (contêiner) | Host | Interna | Protocolo | Autenticação | Fixture |
|---|---|---|---|---|---|
| `tarantula-sim-ssh-cisco-ios` | 16230 | 22 | SSH (OpenSSH 9.2p1, perfil `modern`) | senha | `cisco-ios` |
| `tarantula-sim-ssh-cisco-legacy` | 16231 | 22 | SSH (perfil `legacy`) | senha | `cisco-ios` |
| `tarantula-sim-ssh-fortios` | 16232 | 22 | SSH | senha | `fortios` |
| `tarantula-sim-ssh-junos` | 16233 | 22 | SSH (perfil `pubkey`) | **chave pública** (senha recusada) | `junos` |
| `tarantula-sim-ssh-mikrotik` | 16234 | 22 | SSH | senha | `mikrotik` |
| `tarantula-sim-ssh-aruba-aoscx` | 16235 | 22 | SSH (perfil `modern`), CLI AOS-CX | senha | `aruba-aoscx` |
| `tarantula-sim-ssh-aruba-os-switch` | 16236 | 22 | SSH (perfil `legacy`), CLI ArubaOS-Switch | senha; `enable` com senha | `aruba-os-switch` |
| `tarantula-sim-ssh-huawei-vrp` | 16237 | 22 | SSH (perfil `modern`), CLI Huawei VRP | senha | `huawei-vrp` |
| `tarantula-sim-ssh-lab-pty` | 16238 | 22 | SSH (perfil `modern`) **com PTY** (`TSIM_SSH_PTY=1`), CLI Cisco IOS sintética | senha; `enable` com senha | `cisco-ios` |
| `tarantula-sim-ssh-lab-write` | 16240 | 22 | SSH (perfil `modern`), persona de **ESCRITA** (rótulo `lab`, privilégio 15) | senha | `lab-write-ios` |
| `tarantula-sim-telnet-cisco-ios` (`--telnet`) | 16323 | 23 | Telnet legado (RFC 854/855 mínimo) | Username/Password | `cisco-ios` |
| `tarantula-sim-telnet-aruba-os-switch` (`--telnet`) | 16324 | 23 | Telnet legado (mesmo motor) | Username/Password; `enable` | `aruba-os-switch` |
| `tarantula-sim-telnet-huawei-vrp` (`--telnet`) | 16325 | 23 | Telnet legado (mesmo motor) | Username/Password | `huawei-vrp` |
| `tarantula-sim-telnet-lab-write` (`--telnet`) | 16326 | 23 | Telnet legado, persona de **ESCRITA** (mesmo motor) | Username/Password | `lab-write-ios` |
| `tarantula-sim-rest-fortios` | 16443 | 443 | HTTPS (TLS 1.2+, PKI de teste) | `Authorization: Bearer` | `fortios/rest` |
| `tarantula-sim-rest-aoscx` | 16444 | 443 | HTTPS (TLS 1.2+, PKI de teste), REST v10.08 | login `POST /rest/v10.08/login` e cookie `id` | `aruba-aoscx/rest` |
| `tarantula-sim-snmp-v2c` | 16161/udp | 161 | SNMP v2c (comunidade só leitura) | comunidade | `snmp` |
| `tarantula-sim-snmp-v3` | 16162/udp | 161 | SNMP v3 authPriv SHA/AES | usuário/senha | `snmp` |
| `tarantula-sim-snmp-aruba-v2c` | 16163/udp | 161 | SNMP v2c (sysObjectID de teste, família Aruba) | comunidade | `snmp-aruba` |
| `tarantula-sim-snmp-aruba-v3` | 16164/udp | 161 | SNMP v3 authPriv SHA/AES (família Aruba) | usuário/senha | `snmp-aruba` |
| `tarantula-sim-snmp-huawei-v2c` | 16165/udp | 161 | SNMP v2c (sysObjectID de teste, família Huawei) | comunidade | `snmp-huawei` |
| `tarantula-sim-snmp-lldp-a-v2c` | 16167/udp | 161 | SNMP v2c, par LLDP bilateral (A enxerga B) | comunidade | `snmp-lldp-a` |
| `tarantula-sim-snmp-lldp-b-v2c` | 16168/udp | 161 | SNMP v2c, par LLDP bilateral (B enxerga A) | comunidade | `snmp-lldp-b` |
| `tarantula-sim-snmp-huawei-v3` | 16166/udp | 161 | SNMP v3 authPriv SHA/AES (família Huawei) | usuário/senha | `snmp-huawei` |
| `tarantula-sim-nats` (L2) | 16422, 16822 | 4222, 8222 | NATS 2.15.1 com JetStream | — | — |
| `tarantula-sim-toxiproxy` (L2) | 16474 (API); 16520, 16530–16532 (proxies) | — | toxiproxy 2.12.0 | — | — |

Proxies de falha: `tsim-ssh-cisco-ios` (16530), `tsim-telnet-cisco-ios` (16531, só com `--telnet`) e `tsim-rest-fortios`
(16532). Rede interna `tarantula-sim-net` (`--internal`). Portas 15432, 15433, 18080, 18100, 8989, 14222, 14460 e 12123
são recusadas pelo script.

Personas REST de cenário negativo (mesmo token): `/api/v2/monitor/redirect` (302 para `outro-host.test`),
`/api/v2/monitor/huge` (8 MiB), `/api/v2/monitor/deep` (2000 níveis). Caminhos fora das rotas: 404; POST: 405.

## O que cada persona prova (e o que não prova)

Prova (E3, "validado em simulador"), com a transcrição **inteira** comparada byte a byte com a fixture:
- SSH: conexão, autenticação ok e errada (`Permission denied`), prompts de modo (`>`/`#`/`[user@host] >`/`<host>`/
  `[host]`), `terminal length`, `enable` com senha, paginação com marcador SEM fim de linha, que espera UMA tecla
  (`q`/Ctrl-C interrompe; qualquer outra, inclusive Enter, avança) e é apagado por CR, espaços, CR, como no
  equipamento real e como o AGENT avança (`send_key`) (`--More--`, `---(more)---`,
  `-- MORE --`, `---- More ----`), erro de comando no formato do alvo (caret e `% Invalid input detected`,
  `Unknown action 0`, `unknown command.`, `bad command name`, `Invalid input: '<token>'`,
  `Error: Unrecognized command found at '^' position.`), `show full-configuration`,
  `show configuration | display set`, `/export`, `show version`/`display version`, `show interface brief`,
  `show lldp neighbor-info`, `display current-configuration`, `system-view` e `return` (troca de visão),
  saída de fixtures; chave pública no perfil junos; negociação legada (ver LAB-SIMULADORES.md §8.2 e §8.5).
- Telnet: negociação IAC mínima, login ok e três tentativas erradas, mesma sessão do IOS (cisco-ios,
  aruba-os-switch e huawei-vrp, com o mesmo roteiro do SSH).
- REST fortios: TLS com a CA de teste (rejeita a CA do sistema), 401 sem/ com token errado, fixtures de
  `monitor/system/status` e `cmdb/system/global`, 302 não seguido, resposta grande transmitida, JSON profundo,
  404 e 405.
- REST aoscx: TLS com a CA de teste; login por cookie (senha errada sem cookie; cookie inventado, sem cookie ou
  encerrado por `logout` recebem 401); `GET /rest/v10.08/system` e `.../system/interfaces` iguais às fixtures
  (bytes); POST em rota de leitura 405 com `Allow: GET`; caminho fora das rotas 404.
- SNMP: `sysDescr`, `sysName`, `ifDescr`, `lldpRemSysName` e `sysObjectID` servidos de fixtures (famílias
  cisco, aruba e huawei); comunidade errada sem resposta; authPriv SHA/AES funciona e senha de privacidade errada
  não responde.
- Persona de ESCRITA (`lab-write-ios`, LAB2 13/11/2026; **rótulo `lab`, não é equipamento de fabricante**): `configure terminal`,
  `vlan N` (1 a 4094; as reservadas `reserved_vlans` do manifest são recusadas pelo "equipamento"), `name X`, `exit`, `end`;
  o estado muta em memória do processo (Telnet) ou no arquivo `/tmp/tsim-state-lab-write-ios.json` dentro do contêiner (SSH,
  um processo por sessão) e `show running-config` o reflete; comando inválido recebe o erro do manifest (`% Invalid input
  detected at '^' marker.` / `% Incomplete command.`); `drop_after_apply` (`vlan 4090`) aplica e FECHA a conexão sem
  responder (estado incerto). Reiniciar o contêiner zera o estado (Telnet) e regenera as chaves de host (SSH).
- LLDP: `lldpRemTable` com as colunas 4 a 9 (os subtipos `lldpRemChassisIdSubtype` e `lldpRemPortIdSubtype` são
  publicados: `local` (7) para o chassi e `interfaceName` (5) para a porta, porque o `pass_persist` só serve texto; o
  subtipo `macAddress` com seis octetos não é servido); o par `snmp-lldp-a`/`snmp-lldp-b` se enxerga mutuamente.
- Falhas: latência de 800 ms no banner SSH, corte (EOF ou recusa) e restauração pelo toxiproxy.
- Isolamento: portas publicadas somente em 127.0.0.1.

Não prova:
- que o firmware ou o software real se comporta assim; as fixtures seguem documentação pública e são sintéticas;
- E4 (VM ou host dedicado) nem E5 (equipamento físico);
- cobertura de modelos, versões ou quirks de firmware; configuração gravada (`write memory`) não existe e a
  mutação de configuração existe só na persona de escrita de laboratório (VLANs, mínima; rótulo `lab`);
- o cliente Rust do produto (os testes usam `ssh`/`snmpget` do OpenSSH/Net-SNMP e sondas stdlib);
- SNMP v2c pelo **host** Windows: o UDP publicado pelo Podman no WSL não alcança o host (ICMP inalcançável, observado
  em 23/10/2026); a verificação v2c roda dentro da rede interna e o teste pelo host fica como "não executado";
- ifXTable (ifName, ifAlias), chaves de host DSA e algoritmos fora do perfil legado;
- que os comandos, prompts, mensagens de erro, marcadores de paginação, OIDs (`sysObjectID`) e rotas REST de
  Aruba (AOS-CX, ArubaOS-Switch) e Huawei VRP correspondem ao equipamento real: são **sintéticos**, escritos segundo
  convenções gerais de documentação pública, e **não foram conferidos** contra a documentação oficial dos fabricantes
  nesta versão (ver LAB-SIMULADORES.md §8.5);
- demais famílias do catálogo (DEC-113) além de Cisco IOS, FortiOS, Junos, MikroTik, Aruba e Huawei VRP.

## Limpeza e disco

- `down` remove contêineres, rede e volume do laboratório. `down --images` remove as imagens `tarantula-sim-*`.
- Ao reconstruir a imagem, `lab_sim.py` remove só imagens penduradas com rótulo `tarantula.lab=sim`.
- Não há `podman image prune` global: o script não apaga imagens de outros projetos.
- `down --purge` apaga a PKI e os segredos de teste em `.local\lab-sim`; o `up` seguinte gera tudo de novo.

## Segurança e limites

- Sem rede real além do `apt` (na construção da imagem) e de `podman pull` de imagens ausentes. A rede
  `tarantula-sim-net` é criada com `--internal` (sem rota para fora); esse efeito não tem teste próprio nesta versão.
- Senhas de teste são geradas por `secrets.token_urlsafe`, ficam em `.local` e são passadas aos contêineres por montagem
  somente leitura, nunca na imagem. A evidência grava hashes e nunca segredos (`run_evidence.py` recusa gravar se
  encontrar um valor de segredo no relatório).
- Telnet e a senha de `enable` trafegam em claro; é aceitável apenas por ser simulador local (DEC-038 exige a
  opção explícita na organização e no ativo em produção).
- Versões de pacote fixadas em `images/debian/Containerfile`. Se a Debian retirar uma versão, o build falha de forma
  explícita e a versão deve ser reavaliada e registrada na evidência.
