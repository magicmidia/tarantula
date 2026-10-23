# Laboratório de simuladores (L1 PKI de teste, L2 NATS JetStream e toxiproxy)

Infraestrutura de **teste descartável** do roadmap (§4.2, L1 e L2; DEC-113). Dados sintéticos, somente
`127.0.0.1`, nenhum acesso à rede real, a ativos reais ou a equipamentos. Não produz evidência E4/E5
(`docs/superpowers/plans/2026-10-22-roadmap-produto-completo.md`, §0.2) e não substitui a matriz de plataformas.
Os simuladores de equipamento (SSH, Telnet, SNMP, REST) não estão aqui: ver `docs/desenvolvimento/LAB-SIMULADORES.md`.

## Arquivos (versionados em `docs/desenvolvimento/lab-sim/`)

| Arquivo | Função |
|---|---|
| `lab-sim.ps1` | Wrapper PowerShell fino; delega a `lab_sim.py` com `python -X utf8`. |
| `lab_sim.py` | Biblioteca padrão. Comandos `up`, `down [--purge]`, `status`, `pki [--regenerate \| --verify]`, `smoke`. |
| `smoke_test.py` | Teste de fumaça (stdlib, só 127.0.0.1): NATS/JetStream e toxiproxy. |
| `pki-gen.sh` | Roda **dentro** do contêiner openssl: gera e verifica a PKI de teste. Sem rede (`--network none`). |
| `ca.cnf` | Configuração openssl da PKI de teste (CAs, extensões, identidades de AGENT). |

## Uso (raiz do repositório)

```powershell
powershell -NoProfile -ExecutionPolicy Bypass -File docs\desenvolvimento\lab-sim\lab-sim.ps1 up
powershell -NoProfile -ExecutionPolicy Bypass -File docs\desenvolvimento\lab-sim\lab-sim.ps1 smoke
powershell -NoProfile -ExecutionPolicy Bypass -File docs\desenvolvimento\lab-sim\lab-sim.ps1 pki
powershell -NoProfile -ExecutionPolicy Bypass -File docs\desenvolvimento\lab-sim\lab-sim.ps1 status
powershell -NoProfile -ExecutionPolicy Bypass -File docs\desenvolvimento\lab-sim\lab-sim.ps1 down
```

Equivalente direto: `python -X utf8 docs\desenvolvimento\lab-sim\lab_sim.py <comando>`.

- `up` é idempotente: cria o que falta, reinicia o que estiver parado e não recria o que existe. Não inicia a
  máquina Podman (se estiver desligada, o comando para e pede `podman machine start`). Se a imagem não existir
  localmente, tenta `podman pull` (única ação de rede permitida).
- `pki` reaproveita a PKI existente (marcador `.local\lab-sim\pki\.gerado`). `--regenerate` apaga e gera de novo;
  `--verify` só roda as verificações.
- `down` remove **somente** contêineres/volumes/rede com prefixo `tarantula-sim-` e rótulo `tarantula.lab=sim`.
  Não toca em `tarantula-ond01-visual-*`, `tarantula-ond00-*` nem em outros recursos. `--purge` apaga também
  `.local\lab-sim` (PKI de teste). Sem `--purge`, a PKI é preservada.

## Recursos e portas

| Recurso | Nome | Endereço no host | Imagem (tag fixada; digest observado) |
|---|---|---|---|
| NATS 2.15.1, JetStream em arquivo (`/data`, volume `tarantula-sim-nats-data`) | `tarantula-sim-nats` | cliente `127.0.0.1:16422`; monitoramento `127.0.0.1:16822` | `docker.io/library/nats:2.15.1` (`sha256:fa1b31eb…9a209b5`) |
| toxiproxy 2.12.0 (API) | `tarantula-sim-toxiproxy` | API `127.0.0.1:16474` | `ghcr.io/shopify/toxiproxy:2.12.0` (`sha256:a3e24437…2fef8`) |
| Proxy de teste `tarantula-sim-nats` (criado pelo smoke) | — | `127.0.0.1:16520` → `tarantula-sim-nats:4222` | — |
| Rede interna sem saída | `tarantula-sim-net` | — (`podman network create --internal`) | — |
| Contêiner openssl efêmero (só PKI) | `tarantula-sim-pki-<pid>` | nenhum (`--network none`) | `docker.io/library/rust:1.97.1-bookworm` (`sha256:408fe880…a46f6`), openssl 3.0.20 |

Portas em uso em outros laboratórios e proibidas aqui: 15432, 15433, 18080, 18100, 8989, 14222, 14460, 12123.
`lab_sim.py` recusa portas fora de 16000–16999 e portas reservadas, e verifica se a porta está livre antes de criar.

Os digests são os observados com `podman image inspect` em 23/10/2026; o `run` usa a tag com `--pull=never`.

## PKI de teste (L1)

Gerada em `.local\lab-sim\pki\` (ignorado pelo Git: regra `/.local/` em `.gitignore`). Nada é versionado.
A geração e a verificação ocorrem no contêiner openssl; o resultado fica em `verificacao.txt`.

| Arquivo | Conteúdo | Resultado esperado de `openssl verify` (CA raiz `root-ca.crt`) |
|---|---|---|
| `root-ca.crt/.key` | raiz de teste, 10 anos | — |
| `int-ca.crt/.key` | intermediária de teste (pathlen 0), 5 anos | — |
| `ca-chain.pem` | intermediária + raiz | — |
| `server.crt/.key` | servidor (`tarantula-sim.test`, IP 127.0.0.1), 365 dias | OK |
| `agent-lab-01.crt/.key` | AGENT válido, **180 dias**, URI `urn:tarantula:agent:lab-01` | OK |
| `agent-lab-02-expired.crt/.key` | AGENT **vencido** (2023-01-01 a 2023-06-01) | rejeitado: `certificate has expired` |
| `agent-lab-99-wrong-san.crt/.key` | AGENT com **SAN errado** (`lab-99`), cadeia válida | OK na cadeia; identidade difere de `lab-01` |
| `agent-lab-01-wrong-ca.crt/.key` | AGENT com identidade `lab-01`, emitido pela **CA errada** | rejeitado: `unable to get local issuer certificate` |
| `rogue-ca.crt/.key` | CA não confiável (controle do caso acima) | valida apenas contra si mesma |
| `verificacao.txt` | saída das verificações | — |

A identidade `urn:tarantula:agent:<id>` é convenção **deste laboratório**; a regra de identidade do SERVER
ainda não está confirmada e este material não a declara.

Chaves privadas existem apenas em `.local\lab-sim\pki\`. Não copiar para o repositório, para logs ou para MCP
remoto. Não são segredos reais: são sintéticas e descartáveis, mas seguem a regra de não versionar chaves.

## Teste de fumaça (`smoke`)

`smoke_test.py` prova:
1. NATS: `/healthz`, `/varz` (versão 2.15.1, `jetstream`), `/jsz` (`store_dir` em `/data`); pelo protocolo cliente,
   a API `$JS.API` responde, cria um stream em arquivo, publica com PubAck, confere 1 mensagem armazenada e remove.
2. toxiproxy: repassa INFO e PING/PONG do NATS; latência de 800 ms aplicada (handshake ≥ 700 ms); ao desabilitar o
   proxy, a conexão aberta é encerrada e novas conexões recebem EOF ou recusa; ao reabilitar, o repasse volta.

Saída 0 somente com todas as verificações aprovadas. Cada falha aparece como `FAIL` e o código de saída é 1.

## Limpeza e estado

- Após o teste, rode `down`. Ele remove os contêineres `tarantula-sim-*`, a rede e o volume de dados do NATS.
- A PKI permanece em `.local\lab-sim` até `down --purge`.
- Ausência de contêineres do laboratório não indica falha da PKI, e vice-versa.

## O que este laboratório prova e o que não prova

Prova (E3 para simuladores, ou E2 para as ferramentas de teste):
- imagens fixadas por tag e digest; JetStream habilitado e operacional em arquivo no NATS 2.15.1;
- toxiproxy 2.12.0 repassa, adiciona latência e corta conexões TCP reais ao NATS;
- PKI de teste com os cinco casos listados, verificada por `openssl verify` no contêiner.

Não prova:
- persistência do JetStream após reinício do contêiner ou do host;
- comportamento de clientes Rust do produto (o cliente do smoke é um socket mínimo de teste);
- cobertura de fabricantes, personas de equipamento, SNMP, SSH, Telnet ou REST (ver `LAB-SIMULADORES.md`);
- falta de espaço (ENOSPC), libfaketime, NTS ou volume pequeno (L2 da roadmap, não cobertos aqui);
- qualquer homologação em Ubuntu Server, Windows Server ou Windows 11 (matriz DEC-040).

Verificação de regressão: com o NATS parado (`podman stop tarantula-sim-nats`), o `smoke_test.py` retorna código 1
com 2 de 5 verificações aprovadas (controle negativo executado em 23/10/2026; o contêiner foi reiniciado em seguida).
