# Laboratório de simuladores — relatório L3

**Data:** 23/10/2026. **Escopo:** roadmap `docs/superpowers/plans/2026-10-22-roadmap-produto-completo.md` §4 (L1 e L2 implementados; L3 estudado, não implementado). **Base:** DEC-113 (simuladores em contêiner Podman em loopback; simulador não certifica suporte físico) e DEC-114/P-01 (política de dependências).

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
- Nenhuma persona de equipamento (L3/L4) existe ainda. Nenhum simulador SSH, Telnet, SNMP ou REST foi instalado ou executado.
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

1. Autorizar construir uma imagem com `sshd` (opção SSH-A), com rede somente para pacotes.
2. Confirmar a classificação P-01 do pacote `snmpsim-lextudio` (ou escolher Net-SNMP).
3. Confirmar que os simuladores ficam em Python stdlib (opções A de Telnet e REST), sem nova dependência.
4. Aprovar a execução de `lab-sim.ps1` no Windows (não executado nesta sessão).

## 7. Próximo passo sugerido

Verificar licença, versão e manutenção das opções marcadas "a verificar"; depois, uma persona Telnet mínima (stdlib) como primeiro simulador de L3, com testes de negociação e de prompt.
