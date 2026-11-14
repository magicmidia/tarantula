# Laboratório de simuladores — relatório L3

**Data:** 23/10/2026. **Escopo:** roadmap `docs/superpowers/plans/2026-10-22-roadmap-produto-completo.md` §4 (L1 e L2 implementados; L3 implementado em 23/10/2026 para SSH, Telnet, REST e SNMP; ver §8). **Base:** DEC-113 (simuladores em contêiner Podman em loopback; simulador não certifica suporte físico) e DEC-114/P-01 (política de dependências).

Nada aqui é E4 ou E5. Simulador não prova suporte a equipamento real (roadmap §0.2 e §4.3).

## 1. Como subir, verificar e descer

Arquivos: `docs/desenvolvimento/lab-sim/` (ver `README.md` dessa pasta). Raiz do repositório:

```powershell
powershell -NoProfile -ExecutionPolicy Bypass -File docs\desenvolvimento\lab-sim\lab-sim.ps1 up
powershell -NoProfile -ExecutionPolicy Bypass -File docs\desenvolvimento\lab-sim\lab-sim.ps1 smoke
powershell -NoProfile -ExecutionPolicy Bypass -File docs\desenvolvimento\lab-sim\lab-sim.ps1 pki
powershell -NoProfile -ExecutionPolicy Bypass -File docs\desenvolvimento\lab-sim\lab-sim.ps1 down
```

Equivalente com Python: `python -X utf8 docs\desenvolvimento\lab-sim\lab_sim.py up|smoke|pki|down|status`.
O wrapper `lab-sim.ps1` não foi executado nesta sessão (ver seção 4); a lógica foi executada pelo `lab_sim.py`.

## 2. Portas, recursos e imagens

| Recurso | Endereço (só 127.0.0.1) | Imagem (tag exata) |
|---|---|---|
| `tarantula-sim-nats` (NATS JetStream em arquivo) | cliente 16422, monitoramento 16822 | `docker.io/library/nats:2.15.1` |
| `tarantula-sim-toxiproxy` | API 16474; proxy de teste 16520 | `ghcr.io/shopify/toxiproxy:2.12.0` |
| PKI de teste (contêiner efêmero, sem rede) | — | `docker.io/library/rust:1.97.1-bookworm` (openssl 3.0.20) |

Rede interna `tarantula-sim-net` (`--internal`), volume `tarantula-sim-nats-data`. Faixa 16000–16999; portas 15432, 15433, 18080, 18100 e 8989/14222/14460/12123 são recusadas pelo script. Digests observados estão no `README.md` da pasta.

**Limpeza:** `down` remove apenas recursos com prefixo `tarantula-sim-` e rótulo `tarantula.lab=sim`. Não toca em `tarantula-ond01-visual-postgres`, em `tarantula-ond00-*` nem em outros contêineres. A PKI de teste fica em `.local\lab-sim\pki` (ignorado pelo Git) até `down --purge`.

## 3. O que foi provado (executado nesta sessão)

- **PKI de teste** (`pki`): 11 verificações passaram dentro do contêiner openssl (servidor válido; AGENT válido de 180 dias; AGENT vencido rejeitado por `certificate has expired`; AGENT de CA errada rejeitado por `unable to get local issuer certificate`; AGENT com SAN errado com identidade diferente; controle da CA não confiável). Verificação repetida em modo `--verify` com o mesmo resultado.
- **NATS 2.15.1 com JetStream:** monitoramento `/healthz`, `/varz` (`jetstream` presente) e `/jsz` (`store_dir=/data/jetstream`); pelo protocolo cliente, a API `$JS.API` responde; stream em arquivo criado, publicação com PubAck (`seq` 1), estado com 1 mensagem e remoção.
- **toxiproxy 2.12.0:** repassa INFO e PING/PONG do NATS; latência de 800 ms aplicada (handshake de 1,6 s); ao desabilitar o proxy a conexão aberta é encerrada; novas conexões recebem EOF sem dados (observado: o toxiproxy aceita o TCP e fecha, não recusa); ao reabilitar, o repasse volta.
- **Teste de fumaça completo:** 22/22 verificações aprovadas (após o ciclo `down` → `up` do zero).
- **Idempotência:** `up` repetido não recria recursos; `down` repetido informa "nada a remover".
- **Controle negativo:** com `tarantula-sim-nats` parado, o teste retornou código 1 com 2/5 verificações aprovadas (falhas detectadas, não mascaradas).

## 4. O que NÃO foi provado

- `lab-sim.ps1` não foi executado: o ambiente de execução desta sessão bloqueou invocações de PowerShell. Só a lógica Python foi rodada. Precisa de execução real no Windows antes de ser tratado como pronto.
- Persistência do JetStream após reinício do contêiner ou do host; ENOSPC; libfaketime; NTS (L2 do roadmap ficou parcial).
- O cliente do teste é um socket mínimo; não prova o cliente Rust do produto.
- (Histórico desta seção; superado pela §8.) Nesta data não havia persona de equipamento instalada ou executada.
- Nenhuma afirmação de homologação de SO (matriz DEC-040).

## 5. Estudo de simuladores (sem instalação)

**Método e limite:** nenhuma opção foi instalada, baixada ou executada. Licença, versão e situação de manutenção são de conhecimento prévio do autor, **não conferidos online nesta sessão**. Antes de adotar qualquer item, conferir na fonte oficial (licença do arquivo `LICENSE`, última release, data do último commit). Campo "P-01" aplica a política de DEC-114: permissiva (MIT, Apache-2.0, BSD, ISC, MPL) com versão fixa e auditoria do Sênior; cripto ou rede nova e copyleft voltam ao responsável.

Premissa comum: nenhuma opção desta tabela adiciona crate ao workspace Rust, exceto a opção Rust (russh), marcada como tal.

### 5.1 SSH — persona Cisco IOS

| Opção | Licença (a verificar) | Linguagem | Versão (a fixar) | Mantida? | Dependência nova | P-01 |
|---|---|---|---|---|---|---|
| A. OpenSSH `sshd` em contêiner + persona Python (stdlib) acionada por `ForceCommand`, com máquina de estados de modo `enable`/configuração | BSD (OpenSSH) | C + Python stdlib | OpenSSH da distribuição, fixada por pacote | sim | só imagem com `sshd`; construir a imagem exige baixar pacotes (rede) | permissiva; construção da imagem precisa de decisão |
| B. `asyncssh` (servidor em Python) | EPL-2.0 ou GPL-2.0 (dupla; verificar) | Python | 2.x, a fixar | sim (verificar) | pacote Python novo | copyleft fraco: voltar ao responsável |
| C. `russh` (servidor em Rust) | Apache-2.0 | Rust | fixar no `Cargo.lock` | sim | crate de criptografia no workspace | **voltar ao responsável** (cripto) |
| D. `paramiko` (servidor) | LGPL-2.1 (verificar) | Python | 3.x, a fixar | sim | pacote Python novo | copyleft: voltar ao responsável |
| E. imagens do fabricante (Cisco IOSv/CSR 1000v, Cisco Modeling Labs) | proprietária (EULA) | — | — | — | imagem proprietária | **excluída**: licença e origem |

**Recomendação:** opção A. Reutiliza o SSH real (criptografia e protocolo não são reimplementados), não exige dependência de linguagem e mantém a persona em código de teste versionado. Limite: o motor de modos e saídas é nosso e precisa ser verificado contra a documentação pública do IOS, não contra dumps de clientes (roadmap §4.1). Decisão pendente: autorizar a construção de imagem com `sshd` (rede só para pacotes, fora do laboratório de execução).

### 5.2 Telnet — legado (DEC-038)

| Opção | Licença (a verificar) | Linguagem | Versão | Mantida? | Dependência nova | P-01 |
|---|---|---|---|---|---|---|
| A. `socketserver` + negociação RFC 854/855 próprias (stdlib) | própria | Python stdlib | Python 3.13.0 (observado) | — | nenhuma | conforme |
| B. `telnetsrv` (PyPI) | verificar | Python | a fixar | verificar | pacote novo | verificar |
| C. `telnetd` do busybox ou do inetutils em contêiner | GPL-2.0 / GPL-3.0 (copyleft) | C | distribuição | sim | imagem | copyleft: como processo externo em contêiner, voltar ao responsável |

Observação: `telnetlib` foi removido da biblioteca padrão no Python 3.13 (PEP 594). A opção A não depende dele. **Recomendação:** A, por não ter dependência e cobrir o necessário para personas (prompts, banners, negociação básica). Limite: não implementa todas as opções de RFC 1143.

### 5.3 SNMP v2c/v3

| Opção | Licença (a verificar) | Linguagem | Versão | Mantida? | Dependência nova | P-01 |
|---|---|---|---|---|---|---|
| A. `snmpsim-lextudio` (fork de `snmpsim`) | BSD-2-Clause (verificar) | Python | a fixar | verificar (o original está parado) | pacote Python novo | permissiva; instalação precisa de aprovação (DEC-012) |
| B. `snmpd` do Net-SNMP em contêiner, com MIBs/`snmpd.conf` de teste | licença Net-SNMP (BSD-like; verificar) | C | 5.9.x a fixar | sim | imagem com pacote | permissiva; imagem precisa de decisão |
| C. `pysnmp` (agente próprio) | BSD-2 (verificar) | Python | a fixar | verificar | pacote Python novo | permissiva; aprovação |

**Recomendação:** A, por ser o escolhido no roadmap (L3) e por tratar muitos dispositivos a partir de arquivos de dados, o que casa com personas dirigidas por arquivos. Antes de adotar: confirmar a manutenção do fork e aprovar o pacote Python. Alternativa de baixa dependência: B.

### 5.4 REST/HTTPS — FortiOS e outros

| Opção | Licença (a verificar) | Linguagem | Versão | Mantida? | Dependência nova | P-01 |
|---|---|---|---|---|---|---|
| A. `http.server` + `ssl` (stdlib) com fixtures JSON a partir da documentação pública do FortiOS | própria | Python stdlib | 3.13.0 | — | nenhuma | conforme |
| B. WireMock standalone (imagem de contêiner) | Apache-2.0 | Java | a fixar | sim | JVM na imagem | permissiva; imagem a aprovar |
| C. Mockoon CLI (imagem de contêiner) | MIT | Node.js | a fixar | verificar | toolchain Node | permissiva; a regra de ferramentas do AGENTS.md é Python |
| D. FortiGate-VM (avaliação ou licenciada) | proprietária | — | — | — | imagem/licença do fabricante | **excluída** |

**Recomendação:** A para a primeira persona (fluxo de token, prefixos `/api/v2/cmdb` e `/api/v2/monitor`, limites, paginação, JSON). TLS com o certificado de servidor da PKI de teste (`pki`), que exige confiar a CA de teste no cliente. Migrar para B só se o casamento de requisições ficar complexo.

## 6. Decisões pendentes (voltam ao responsável)

1. **Resolvido por DEC-126** (imagem Debian 12 com OpenSSH `sshd`; versões exatas fixadas; construída em 23/10/2026).
2. **Resolvido por DEC-126**: Net-SNMP (`snmpd`) em contêiner; `snmpsim` não foi usado.
3. **Resolvido por DEC-126**: Telnet e REST em Python stdlib, sem dependência nova. O SSH usa OpenSSH e um motor de persona em Python stdlib (ver §8.1).
4. **Pendente**: `lab-sim.ps1` não foi executado nesta sessão (a invocação de PowerShell foi bloqueada pelo guard do worktree); a lógica foi executada por `lab_sim.py`, que o wrapper chama.

## 7. Próximo passo sugerido

Revisão do Pleno e do Sênior do motor e das fixtures (§8); decisão sobre famílias sem persona (Aruba, Huawei VRP); spike de compatibilidade do cliente `russh` contra `tarantula-sim-ssh-cisco-legacy` (DEC-127, OND-03); validação do SNMP pelo host quando o WSL encaminhar UDP. As famílias Aruba e Huawei VRP já têm personas (§8.5); a conferência das fixtures contra a documentação oficial dos fabricantes continua pendente.

## 8. Implementação L3 (23/10/2026; DEC-113, DEC-126)

**Decidido (DEC-126):** SSH por imagem Debian com OpenSSH e personas por script; Telnet e REST em Python stdlib; SNMP com Net-SNMP em contêiner; sem pacote Python de terceiros e sem crate nova no workspace Rust.

**Implementado** (`docs/desenvolvimento/lab-sim/`; detalhes e portas em `lab-sim/README.md`): imagem única `localhost/tarantula-sim-debian:1` (base `debian:bookworm-slim` fixada por digest; `openssh-server`/`openssh-client` 1:9.2p1-2+deb12u10; `snmpd`/`snmp` 5.9.3+dfsg-2+deb12u1; `python3-minimal` 3.11.2-1+b1; `python3.11-minimal` e `libpython3.11-stdlib` 3.11.2-6+deb12u9); personas SSH `cisco-ios` (modern e legacy), `fortios`, `junos` (somente chave pública), `mikrotik`; Telnet `cisco-ios` (só com `--telnet`); REST `fortios` (TLS com a PKI de teste); SNMP v2c e v3 (authPriv SHA/AES); cenário de falhas por toxiproxy; `run_evidence.py`.

**Personas por script:** o motor de CLI é um script Python stdlib (`personas/engine.py`) que lê a fixture (`manifest.json` e arquivos). O mesmo motor atende SSH e Telnet, para que o roteiro seja idêntico nos dois. Não há shell de sistema nem execução de comandos do host. Se o responsável exigir shell no lugar de Python, isso é uma decisão nova.

### 8.1 Perfil legado SSH (spike para o cliente russh, DEC-127)

O perfil `legacy` soma (`+`) à lista padrão do OpenSSH 9.2p1: `KexAlgorithms` `diffie-hellman-group1-sha1` e `diffie-hellman-group14-sha1`; `Ciphers` `aes128-cbc` e `3des-cbc`; `MACs` `hmac-sha1`; `HostKeyAlgorithms` e `PubkeyAcceptedAlgorithms` `ssh-rsa`; chave de host RSA. Observado (`sshd -T` e `ssh -v`, na evidência): um cliente **somente** com esses algoritmos conecta a `tarantula-sim-ssh-cisco-legacy` e negocia `diffie-hellman-group1-sha1`, `ssh-rsa`, `aes128-cbc` e `hmac-sha1`; o mesmo cliente **não** conecta a `tarantula-sim-ssh-cisco-ios`. Limite: a lista efetiva do perfil inclui também os algoritmos modernos, porque o perfil é aditivo. Não representa um equipamento específico.

### 8.2 Resultado observado

- Smoke das personas, execução final (`run_evidence.py --telnet`): **51 aprovadas, 0 falhas, 1 não executada** (de 52). A não executada é `snmp:v2c` pelo host (ver §8.4).
- Relatório final: `lab-sim/evidence/20261023T235433Z-sim.json`. Testes unitários do motor e do IAC **OK** (12 testes); imagem `eaed3b88f594400f4a1`, 190 119 148 bytes (≈181 MiB); daemon `SSH-2.0-OpenSSH_9.2p1 Debian-2+deb12u10`; hash SHA-256 de cada fixture usada. Os relatórios `20261023T234610Z`, `20261023T235001Z` e `20261023T235234Z` são execuções intermediárias, anteriores às últimas correções ou à verificação de `sysObjectID`.
- Smoke NATS/toxiproxy (L2, `lab_sim.py smoke`): **22/22**, sem regressão.
- PKI de teste (`lab_sim.py pki --verify`): todas as verificações passaram.
- Tempos (e2e): `down --images` 35 s (23:47:23 a 23:47:58 UTC); `up --telnet` do zero 24 s (23:48:04 a 23:48:28 UTC), com as camadas de build em cache. Sem cache, o `apt` baixaria os pacotes; esse tempo não foi medido.
- Idempotência: um segundo `up --telnet` não recriou nenhum contêiner (somente "running").

### 8.3 Defeitos encontrados pelo teste e corrigidos (sem enfraquecer a verificação)

1. `sshd` usa a **primeira** diretiva: a base aceitava senha e desabilitava chave, o que deixava o `junos` aceitar senha (teste: "senha é recusada no perfil de chave pública" devolveu código 0). Corrigido: diretivas de autenticação agora ficam só nos perfis.
2. `secret.env` gravado com CRLF no Windows: a senha dentro do contêiner ganhava `\r` (login falhava). Corrigido: gravação em LF, `tr -d '\r'` no entrypoint, e a impressão digital do segredo entra na especificação do contêiner.
3. `snmpd` com o módulo embutido `ifTable` colidia com o `pass_persist`. Corrigido com `-I -ifTable`.
4. Porta recém-liberada após `podman rm` ainda ocupada (corrida). Corrigido: espera pela liberação.
5. Teste de Telnet: a sequência de login não tinha tentativas suficientes para três erros (erro do teste, não do simulador). Corrigido o roteiro do teste.

### 8.4 Limites e lacunas (não é E4/E5; simulador não certifica equipamento)

- **SNMP v2c pelo host Windows não funciona no WSL**: o UDP publicado pelo Podman não alcança o host (`ConnectionResetError`, errno 10054, observado em 23/10/2026). A verificação v2c roda dentro da rede interna; o teste pelo host fica como "não executado". O v3 só tem teste pela rede interna (a sonda de host não tem AES).
- Fixtures sintéticas, a partir de documentação pública; não são dumps de equipamento. "Validado em simulador" é o rótulo permitido.
- Aruba (AOS-CX e ArubaOS-Switch) e Huawei VRP: personas incluídas na trilha S2 (§8.5), com as limitações de fidelidade listadas lá.
- Telnet: negociação RFC 854/855 mínima (recusa todas as opções; sem RFC 1143, NAWS nem TTYPE); senha em claro; sem eco.
- SSH: `PermitTTY no`, então não há pseudo-terminal nem eco; o cenário é de sessão por pipe.
- REST: reproduz apenas as rotas listadas e o cabeçalho de token; não reproduz a API real do FortiOS.
- SNMP: `ifXTable` (ifName, ifAlias) não é servida; o Net-SNMP emite avisos "Cannot adopt OID" pela falta de MIBs (ruído, não erro).
- Falhas: o teste exercita o proxy SSH; os proxies de Telnet e REST existem, mas não foram exercitados.
- Não há mutação de configuração (`write memory`, alterações) nesta versão; isso pertence ao OND-04.
- Commits e push: **não realizados** (ver relatório da trilha).

### 8.5 Trilha S2: famílias Aruba e Huawei VRP (24/10/2026)

**Decidido.** Nenhuma decisão nova. Vale o que já está registrado: catálogo DEC-113 (Aruba AOS-CX e ArubaOS-Switch;
Huawei VRP), motor e imagem de DEC-126 (stdlib, imagem única, sem dependência nova, portas em 127.0.0.1 na faixa
16000–16999) e Telnet opcional e desligado por padrão (DEC-038, `--telnet`). Detalhes em `docs/DECISOES.md`.

**Implementado** (`docs/desenvolvimento/lab-sim/`):
- Personas SSH: `ssh-aruba-aoscx` (perfil `modern`; prompt `host# `), `ssh-aruba-os-switch` (perfil `legacy`, o mesmo
  perfil de algoritmos antigos de `ssh-cisco-legacy`; prompts `host> `/`host# `) e `ssh-huawei-vrp` (perfil `modern`;
  prompts `<host>`/`[host]`).
- Telnet, só com `--telnet`: `telnet-aruba-os-switch` e `telnet-huawei-vrp`, com o mesmo roteiro das personas SSH.
- REST: `rest-aoscx` (`personas/rest_aoscx.py`): `POST /rest/v10.08/login` (formulário; devolve cookie `id`),
  `GET /rest/v10.08/system` e `GET /rest/v10.08/system/interfaces`, `POST /rest/v10.08/logout`; TLS com a PKI de teste.
- SNMP v2c e v3 para as famílias Aruba (`snmp-aruba-v2c/v3`) e Huawei (`snmp-huawei-v2c/v3`), com fixtures próprias
  em `fixtures/snmp-aruba/` e `fixtures/snmp-huawei/` (`sysDescr`, `sysObjectID`, ifTable e LLDP de teste).
- Motor (`personas/engine.py`): comandos casam só no modo atual (assim `quit` sai no modo usuário e volta no modo
  configuração); ação `mode` (troca de visão, `system-view`/`return`); a mensagem de erro passou a citar o primeiro token
  não reconhecido. As personas anteriores não mudam de saída (os testes de regressão continuam passando).
- Entrypoint: o papel `rest` escolhe a API por `TSIM_REST_API` (`fortios`, padrão, ou `aoscx`); o papel `snmp` usa a
  pasta indicada por `TSIM_FIXTURE`.
- Testes: `test_engine.py` (23 testes; inclui paginação, caret, enable, `system-view`/`return`, consistência
  manifest/fixtures/portas); `smoke_sim.py` (novas verificações por persona); `run_evidence.py` grava o `sshd -T` dos
  dois perfis legados.

**Testado** (executado em 24/10/2026; Podman 6.1.0 em WSL; resultados literais em `evidence/20261024T001114Z-sim.json`):
- `test_engine.py`: `Ran 23 tests` / `OK`.
- `lab_sim.py down` (remove só `tarantula-sim-*`) e `lab_sim.py up --telnet` do zero: 21 contêineres `running` (19 personas, NATS e toxiproxy); um segundo `up --telnet` só reporta `running`; a
  construção da imagem reutilizou as camadas de base e apt; o `up` completo levou 39 s.
- `smoke_sim.py --telnet`: **98 aprovadas, 0 falhas, 3 não executadas (de 101)**. As 3 não executadas são
  `sysName.0` pelo host (UDP) das famílias v2c (`snmp:v2c`, `snmp:aruba:v2c`, `snmp:huawei:v2c`), pelo motivo de §8.4.
- `run_evidence.py --telnet`: testes unitários PASS; smoke 98/0/3; imagem `localhost/tarantula-sim-debian:1`,
  ID `7ba121d89f41d13e0b5`, 190 126 827 bytes (≈181 MiB); daemon `SSH-2.0-OpenSSH_9.2p1 Debian-2+deb12u10`;
  perfil legado (`sshd -T`) de `tarantula-sim-ssh-cisco-legacy` e `tarantula-sim-ssh-aruba-os-switch`.
- Sem `--telnet`, a evidência não foi regenerada; as verificações Telnet só rodam com o contêiner de Telnet no ar.

**Defeito encontrado e corrigido no teste (não no simulador).** No checkout Windows deste worktree, os arquivos `.txt`
e `.rsc` das fixtures estão com CRLF (o `.gitattributes` força LF só para `.json`, `.py`, `.sh` etc.). O motor, dentro
do contêiner, lê com normalização de fim de linha, e a comparação do host lia os bytes crus. Resultado antes da
correção: 6 falhas de transcrição (`ssh:cisco-ios`, `ssh:cisco-legacy`, `ssh:fortios`, `ssh:junos`, `ssh:mikrotik` e
`telnet:cisco-ios`), por exemplo 4637 caracteres obtidos contra 4787 esperados, a diferença sendo o CR. Correção no
host (`smoke_sim.py`, `fixture()`): texto normalizado para LF e hash sobre esse texto. O conteúdo das fixtures e o
`.gitattributes` não foram alterados. Pendência: decidir se `fixtures/**` deve ter `eol=lf` no `.gitattributes`.

**Não prova (limites desta trilha):**
- Que os comandos, prompts, mensagens de erro, marcadores de paginação, `sysObjectID` e rotas REST de Aruba e Huawei
  são os do equipamento real. As fixtures são **sintéticas**, escritas segundo convenções gerais de documentação
  pública, e **não foram conferidas** contra a documentação oficial dos fabricantes nesta sessão (sem consulta a
  documentação externa). Antes de usar como referência de compatibilidade, conferir linha a linha.
- `sysObjectID` de teste: `1.3.6.1.4.1.47196.4.1.1.3` (Aruba) e `1.3.6.1.4.1.2011.2.239.5` (Huawei) não foram conferidos
  na MIB do fabricante.
- Aruba AOS-CX REST: sessões sem expiração; sem paginação, filtros nem códigos de erro reais; campos de
  `system.json` são ilustrativos.
- ArubaOS-Switch legado: o perfil SSH é aditivo (a lista efetiva inclui os algoritmos modernos, como em §8.1). Telnet
  com negociação RFC 854/855 mínima, como o cisco.
- Huawei VRP: `system-view` não pede senha de AAA nem checa privilégio; qualquer usuário autenticado entra na visão
  de configuração. Não há `save`, `commit` nem alterações gravadas.
- Sem mutação de configuração: `system-view` só troca o prompt; nenhum comando altera o estado da persona.
- E4, E5 e homologação: nenhum. O resultado é "validado em simulador" para as personas listadas, nunca "suportado".
- Cliente do produto (Rust): não usado; os testes usam `ssh`, `snmpget` e as sondas stdlib.

**Homologado:** nada. Esta trilha não substitui a matriz de plataformas nem a validação em equipamento real (roadmap §0.2 e §4.3).

**Commits:** os arquivos ficaram prontos no worktree `worktree-agent-ad54009638fdc1417`. O guard do worktree recusou
comandos git nesta sessão; nenhum commit foi feito pela trilha (ver relatório).

## 9. Evidência do catálogo de modelos (03-T19)

**Escopo desta seção:** só a evidência E3 do catálogo (`Tarantula-SERVER/models/catalog`); o resto do laboratório segue como nas seções anteriores. Contrato, decisões de autoria, tabela família × protocolo × evidência e limites: [ond03/03-T19-catalogo-evidencia.md](../arquitetura/ond03/03-T19-catalogo-evidencia.md) (índice: [CONTRATO-OND-03](../arquitetura/CONTRATO-OND-03.md)), seção "Catálogo inicial e evidência (03-T19)".

```powershell
$env:TARANTULA_LAB_SIM_RUNTIME = '<.local\lab-sim do laboratório no ar>'
python -X utf8 -B docs\desenvolvimento\lab-sim\run_model_evidence.py            # com as personas Telnet no ar (`up --telnet`)
python -X utf8 -B docs\desenvolvimento\lab-sim\run_model_evidence.py --no-telnet
```

O runner (`run_model_evidence.py`, ao lado de `run_evidence.py`, que continua sendo a evidência das personas) valida o catálogo (`cargo test -p tarantula-device-model --test catalog`), executa o **motor do AGENT** contra as personas SSH, Telnet e REST (`Tarantula-AGENT/tests/catalog_lab.rs`, com `TARANTULA_TEST_REQUIRE_LAB=1`) e executa os passos SNMP do modelo com o cliente Net-SNMP do laboratório (v2c e v3, rede interna). Grava `evidence/<UTC>-catalogo.json`: persona, ID da imagem do contêiner, hash do modelo, hashes das saídas, `executor` e resultado, e rotula `nao_homologado` o que não tem persona ou não foi executado. Nunca grava segredo.

**Resultado (27/10/2026 00:35 UTC, `evidence/20261027T003553Z-catalogo.json`):** validação do catálogo 14/14; motor do AGENT 27 fluxos aprovados, 0 falhas; Net-SNMP 32 aprovados; 59 aprovados no total; 19 entradas elegíveis a `validated_simulator` (listadas no relatório como comandos `attach-evidence`, **não executados**). Em 14/11/2026 (FIX7, sem a casca de paginação; 07-T15a) são **26**, registradas em `Tarantula-SERVER/models/maturity.json`.

**Limites desta evidência (somam-se a §8.4/§8.5):**
- E3 apenas. Simulador não certifica equipamento (DEC-113); nada é E4/E5.
- **As personas paginavam por linha (CORRIGIDO em 13/11/2026, trilha ACE34; o texto abaixo descreve a evidência de 27/10)**: o marcador de página saía seguido de quebra de linha e a persona esperava uma linha. O motor do AGENT (e um terminal real) trata o marcador como linha em andamento e avança com uma tecla. O harness do catálogo usa uma casca de teste (`PagerShim`) para exercitar a paginação; as execuções que paginaram (AOS-CX, ArubaOS-Switch, FortiOS, Junos, VRP) ficam marcadas `adaptacoes` e não são elegíveis. Só o Cisco (que tem `terminal length 0` na persona) e o RouterOS (sem paginação) rodam sem a casca. **Hoje** a persona escreve o marcador sem quebra de linha, lê **um** caractere (`q`/Ctrl-C interrompe, qualquer outra tecla avança, inclusive uma linha vazia) e apaga o marcador (CR, espaços, CR): `catalog_lab` passa os 27 fluxos **sem** a casca (experimento descartável, ver [laboratorio-3-13-11-2026](homologacao/laboratorio-3-13-11-2026.md)) e `huawei.vrp` conclui pelo caminho de job. **FIX7 (13/11/2026): a casca (`PagerShim`) foi retirada de `Tarantula-AGENT/tests/catalog_lab.rs`** e o runner não marca mais `adaptacoes` nem exclui das entradas elegíveis as execuções que paginaram; `catalog_lab`, `collector_ssh_lab`, `collector_telnet` e `run_model_evidence.py` continuam verdes (ver [07-FIX7-correcoes](../arquitetura/ond07/07-FIX7-correcoes.md)).
- **SNMP não é executado pelo motor do AGENT** (transporte não ligado ao motor): o cliente é o Net-SNMP do laboratório; esse executor consta do relatório e SNMP nunca é elegível.
- Faltam personas para: SNMP de FortiOS, ArubaOS-Switch, Junos e RouterOS; REST do RouterOS; `ifXTable` (ifName) em qualquer persona SNMP.
