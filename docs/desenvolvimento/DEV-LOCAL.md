# Ambiente de desenvolvimento local (`tools/dev_up.py`)

Um comando sobe a aplicação inteira em `127.0.0.1` para abrir no navegador e testar à mão. **Dados de teste, só loopback, nenhum equipamento real.** Não é homologação, não substitui a matriz de plataformas e não prova nada além do que está em [Limites](#limites). Só biblioteca padrão do Python; nenhuma dependência de produto.

```powershell
python -X utf8 tools/dev_up.py up              # sobe (ou confirma) tudo; idempotente
python -X utf8 tools/dev_up.py totp            # código TOTP atual do administrador
python -X utf8 tools/dev_up.py status          # o que está no ar
python -X utf8 tools/dev_up.py logs server     # server | web | pg | nats  (-n N linhas)
python -X utf8 tools/dev_up.py smoke           # login real pela WEB + GET das telas principais
python -X utf8 tools/dev_up.py lab             # opcional: personas de simulador + organização/ativos de teste (SEM AGENT)
python -X utf8 tools/dev_up.py down            # para tudo, mantendo os dados
python -X utf8 tools/dev_up.py down --purge    # para tudo e apaga banco, segredos e logs
```

## O que sobe

| Componente | Endereço | Como |
|---|---|---|
| WEB (Laravel/Inertia, assets de `Tarantula-WEB/public/build`) | `http://127.0.0.1:17100` | `php -S` do Laragon, em segundo plano (PID e log em `.local/dev/`) |
| SERVER (REST/OpenAPI) | `http://127.0.0.1:17080` (`/healthz/ready`) | `tarantula-server serve` (perfil `dev`), em segundo plano |
| PostgreSQL 18.6 | `127.0.0.1:17432`, banco `tarantula_dev` | Podman, contêiner `tarantula_dev_pg`, volume `tarantula_dev_pgdata` |
| NATS 2.15.1 com JetStream | `127.0.0.1:17422` | Podman, contêiner `tarantula_dev_nats`, volume `tarantula_dev_natsdata` |

As portas acima são as padrão; se uma estiver ocupada na **primeira** criação, o script usa a próxima livre e a grava em `.local/dev/estado.json` (depois disso são fixas). Só recursos com o prefixo `tarantula_dev_` são criados ou removidos; as imagens têm de estar locais (o script nunca baixa nada). A máquina do Podman precisa estar iniciada (`podman machine start`).

Papéis e banco seguem [instalacao.md](../operacao/instalacao.md): `tarantula_owner` (só `migrate`), `tarantula_app` (runtime do SERVER, membro de `tarantula_runtime`) e `tarantula_console` (recuperação), nenhum `SUPERUSER`/`BYPASSRLS`/`CREATEROLE`. O superusuário do contêiner (`dev_super`) só cria papéis e o banco no `up`. O SERVER sobe com as chaves do cofre de credenciais, de assinatura de pacotes e de gravação do terminal, todas geradas e diferentes entre si; o canal de AGENTs (mTLS) fica **desligado**.

O `up` faz, em ordem: Podman e imagens; contêineres; papéis; compilação offline de `tarantula-server`, `tarantula` (CLI) e do auxiliar de bootstrap, copiados para `.local/dev/bin/` (o cargo nunca esbarra num executável em uso); `tarantula-server migrate`; lista de senhas assinada; primeiro administrador global; SERVER; migração do SQLite da WEB; WEB. Rodar de novo confirma o que já está no ar sem recriar nem apagar nada (alguns segundos); com o SERVER no ar ele não recompila. Para pegar código novo: `up --rebuild` (para SERVER e WEB, recompila, migra e sobe de novo). Mudou o front (`resources/`)? O `up` avisa se `public/build` está mais velho; rode `npm.cmd run build` em `Tarantula-WEB`.

A WEB usa **variáveis de ambiente** do processo (inclusive `APP_KEY`, `APP_URL`, `TARANTULA_SERVER_URL`, SQLite e sessão de 15 min/8 h, DEC-102): `Tarantula-WEB/.env` não é lido nem alterado.

## Entrar

- Abra `http://127.0.0.1:17100`. Login: `dev.admin` (Administrador global de teste). **Senha e segredo TOTP estão em `.local/dev/credenciais.txt`** (com a URL `otpauth://`, para cadastrar num autenticador).
- Sem autenticador: `python -X utf8 tools/dev_up.py totp` imprime o código atual. **Cada código vale para um login** (o SERVER recusa reusar o passo de 30 s): se foi recusado, peça outro depois da virada da janela. O `smoke` também consome um passo; `totp` espera a janela seguinte quando o passo atual foi gasto pelo próprio script.
- O material de recuperação (`TARREC-...`) do administrador está em `.local/dev/recovery-material.txt`; serve para exercitar `recover-with-material` com `TARANTULA_RECOVERY_DATABASE_URL` do login `tarantula_console` (senha em `segredos.json`).
- A CLI está em `.local/dev/bin/tarantula.exe` (`--server http://127.0.0.1:17080`).

## Onde ficam os arquivos (`.local/dev/`, ignorado pelo Git; **nunca versionar nem compartilhar**)

| Arquivo | Conteúdo |
|---|---|
| `credenciais.txt` | URLs, login, senha, TOTP (base32 e `otpauth`) do administrador |
| `segredos.json` | senhas dos papéis do PostgreSQL, as seis chaves (64 hex), `APP_KEY`, administrador |
| `estado.json` | portas, chave pública da lista de senhas, marcas internas (não são segredos) |
| `recovery-material.txt` | material de recuperação do primeiro administrador |
| `blocklist/` | lista de senhas assinada (de TESTE) e `.sig` |
| `bin/`, `logs/`, `run/`, `web.sqlite` | executáveis copiados, log e PID de SERVER/WEB, SQLite de sessões/cache da WEB |

O script nunca imprime valores de `segredos.json`; saída de filhos passa por um filtro que troca qualquer segredo conhecido por `***`. O `down --purge` apaga só o que o script cria (qualquer outro item que já estivesse em `.local/dev/` é mantido e contado).

## A lista de senhas bloqueadas NÃO é a real

O SERVER não sobe nem faz `bootstrap` sem uma lista assinada. Aqui ela é uma **lista de teste**: três hashes sintéticos, assinada com um par Ed25519 gerado na hora pelo auxiliar do laboratório visual (`docs/desenvolvimento/lab-visual/lab-helper`, `blocklist`), cuja chave privada é destruída; a chave pública fica em `estado.json`. Ela **não** é a lista do release (que continua sem origem definida, DEC-133): a política de senhas contra a lista real não é exercitada.

## Primeiro administrador sem terminal

O `tarantula-server bootstrap` exige terminal na entrada e na saída e **não foi alterado nem exercitado** por este ambiente. O administrador é criado pelo auxiliar `tarantula-lab-helper bootstrap-admin` (o mesmo do laboratório visual, DEC-099): usa as funções do produto (hash Argon2id, cifra do TOTP, lista assinada, `tarantula.bootstrap_finish` na mesma transação, com o primeiro material de recuperação), sem terminal. É um caminho **de laboratório**, não o de produção.

## `lab` (opcional): personas de simulador, sem AGENT

`dev_up.py lab` chama `docs/desenvolvimento/lab-sim/lab_sim.py up` (personas SSH, REST e SNMP em `127.0.0.1:16xxx`, contêineres `tarantula-sim-*`; veja [LAB-SIMULADORES.md](LAB-SIMULADORES.md)) e cria, pela API, a organização `Laboratório de simuladores (teste)` com um ativo por persona SSH (`sim-cisco-ios`, `sim-fortios`, `sim-mikrotik`, `sim-aruba-aoscx`, `sim-huawei-vrp`, `sim-lab-write`), todos com `management_ip` `127.0.0.1`; a porta real de cada um está no nome de exibição. Idempotente. O `down` só derruba as personas se foi o próprio `lab` que as subiu.

**Não há AGENT local**: nenhuma coleta, sonda de status nem descoberta roda, e os ativos ficam "desconhecidos". Motivos de não ter sido feito (não é falha do produto): (1) a coleta SSH usa a porta do modelo ou 22 (`Tarantula-AGENT/src/jobs.rs`), e as personas só existem em `127.0.0.1:16xxx`; (2) um AGENT nativo exige canal mTLS (PKI gerenciada com raiz offline, certificado TLS do canal), um servidor NTS de laboratório (`tools/e2e-lab/nts-lab`, a confiar via `SSL_CERT_FILE`) e inscrição com grant. O laboratório que já faz tudo isso é `tools/e2e-lab/e2e_lab.py` (SERVER e AGENT Linux em contêineres, rede interna), mas ele **não publica portas para o navegador**.

## Limites

- **Dados de teste e HTTP puro em loopback.** Nada aqui prova produção, TLS, proxy, desempenho, escala nem Windows Server/Ubuntu.
- **Terminal remoto não funciona**: o WebSocket (`/api/v1/terminal/ws`) é encaminhado pelo nginx da WEB (pacote/imagem), que este ambiente não usa (`php -S` só atende a WEB), e a URL pública da instância (`Configurações > Geral`) não está configurada. A tela do terminal abre sem sessão real.
- **Sem canal de AGENTs** (sem coleta, descoberta, escrita em equipamento, topologia real nem terminal), salvo o que o `lab` descreve acima, que também não tem AGENT.
- Binários em perfil `dev` (sem otimização): login e hash Argon2id são mais lentos que em produção. `php -S` atende uma requisição por vez.
- NATS e PostgreSQL sem TLS e sem autenticação de rede forte: aceitável só porque ficam em `127.0.0.1` de uma máquina de desenvolvimento.
- O que foi **provado** ao criar o ambiente (16/11/2026, esta máquina): `up` do zero e repetido, `down` e `up` com os dados mantidos, `down --purge` e `up` de novo; `/healthz/ready` 200 (`messaging: ok`); login do administrador pela WEB (POST `/login` com CSRF e TOTP) e GET de 5 telas principais mais as telas da organização de laboratório, todas 200 com página Inertia. **Não provado**: renderização autenticada num navegador (as credenciais ficam numa pasta que a configuração do agente de IA deste projeto não deixa ler; só a tela de login foi aberta no navegador embutido, sem erro no console), fidelidade visual, e qualquer fluxo de escrita.

## Problemas comuns

- **Porta ocupada**: `up` aborta dizendo qual; libere-a ou rode `down --purge` e `up` (escolhe outra).
- **Depois de reiniciar o Windows**: `up` religa os contêineres e sobe SERVER e WEB; os dados persistem.
- **"há dados de um ambiente anterior sem os segredos correspondentes"**: perdeu `.local/dev/segredos.json`; `down --purge` e `up` recomeçam limpos.
- **Login recusado com TOTP**: o passo de 30 s já foi usado; espere a virada e rode `totp` de novo.
- **Ver o que aconteceu**: `logs server`, `logs web`, `logs pg`, `logs nats`.
