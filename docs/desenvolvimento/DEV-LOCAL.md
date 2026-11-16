# Ambiente de desenvolvimento local (`tools/dev_up.py`)

Um comando sobe a aplicação inteira em `127.0.0.1` para abrir no navegador e testar à mão. **Dados de teste, só loopback, nenhum equipamento real.** Não é homologação, não substitui a matriz de plataformas e não prova nada além do que está em [Limites](#limites). Só biblioteca padrão do Python; nenhuma dependência de produto.

```powershell
python -X utf8 tools/dev_up.py up              # sobe (ou confirma) tudo; idempotente
python -X utf8 tools/dev_up.py totp            # código TOTP atual do administrador
python -X utf8 tools/dev_up.py status          # o que está no ar
python -X utf8 tools/dev_up.py logs server     # server | web | proxy | pg | nats | agent | nts  (-n N linhas)
python -X utf8 tools/dev_up.py smoke           # login real pela WEB + GET das telas principais
python -X utf8 tools/dev_up.py shots           # login real NO NAVEGADOR (Playwright) + PNG de todas as telas e abas + relatório (ver "shots")
python -X utf8 tools/dev_up.py full            # TUDO funcionando e populado: canal de AGENTs, um AGENT real, personas e dados (ver "full")
python -X utf8 tools/dev_up.py lab             # opcional e anterior ao `full`: personas + organização/ativos de teste (SEM AGENT)
python -X utf8 tools/dev_up.py down            # para tudo, mantendo os dados
python -X utf8 tools/dev_up.py down --purge    # para tudo e apaga banco, segredos e logs
```

## O que sobe

| Componente | Endereço | Como |
|---|---|---|
| WEB (Laravel/Inertia, assets de `Tarantula-WEB/public/build`) | `http://127.0.0.1:17100` (porta pública) | **proxy** em Python (`tools/dev_full.py proxy`, só biblioteca padrão) na 17100: HTTP vai ao `php -S` do Laragon na porta interna (17101, `estado.json` `ports.php`) e o WebSocket do terminal (`/api/v1/terminal/ws`) vai direto ao SERVER, como faz o nginx em produção. Os dois em segundo plano (PID e log em `.local/dev/`; `logs web` e `logs proxy`) |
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

**O `lab` sozinho não tem AGENT**: nenhuma coleta nem sonda roda e os ativos ficam "desconhecidos". Para o ambiente completo, com AGENT real, use [`full`](#full-o-ambiente-funcionando-e-populado-agent-real-personas-dados-do-caminho-de-produção) (ele inclui tudo o que o `lab` faz e reaproveita a mesma organização).

## `full`: o ambiente funcionando e populado (AGENT real, personas, dados do caminho de produção)

`dev_up.py full` (idempotente; de zero leva alguns minutos, repetido leva ~1-2 min) faz o `up` e, por cima, liga o que faltava para as telas terem dados **reais**: o SERVER e o AGENT conversam pelo canal mTLS e os dados nascem dessa conversa, não de `INSERT` em tabela de resultado (a semeadura é feita só pela API REST do SERVER; o que o AGENT mede, coleta e avalia volta pelo canal).

| O que `full` liga | Como |
|---|---|
| Canal de AGENTs do SERVER (mTLS gerenciado) | PKI de teste (raiz "offline" em `.local/dev/pki-root`, intermediária selada do SERVER em `.local/dev/pki`), CA e certificado de TESTE do canal (`openssl` do Git for Windows, SAN `localhost`/`127.0.0.1`) em `.local/dev/tls`; artefatos em `.local/dev/artifacts`. O SERVER é reiniciado com o canal ligado. |
| NTS de laboratório (hora confiável do AGENT) | `tools/e2e-lab/nts-lab`, compilado offline para Windows; `127.0.0.1:17460` (UDP 17461). O AGENT confia nele por `SSL_CERT_FILE` (a CA de teste). |
| **Um AGENT nativo do Windows** (`tarantula-agent.exe`) | `check`, `init` (segredo mestre por DPAPI), inscrição com grant de uso único emitido pelo SERVER e `run` em segundo plano; log em `dev_up.py logs agent`. |
| Personas de simulador (`lab_sim.py up`) | SSH em `127.0.0.1:16230..16240`; o AGENT as acessa direto no loopback. |

O que fica **populado**, na organização `Laboratório de simuladores (teste)` (cada item pela API/pelo AGENT):

- Usuários de teste `dev.orgadmin` (administrador da organização), `dev.operador` e `dev.leitor` (senha e TOTP em `.local/dev/credenciais.txt`; código: `totp --user <login>`), com grants de operação sobre equipamento (60 dias; renove rodando `full` depois).
- Dois sites, 9 ativos (7 personas SSH, uma delas a persona com PTY do terminal, uma delas Cisco só com status, um com **senha errada de propósito** e um com **porta fechada de propósito**), credenciais de teste vinculadas, chaves de host aprovadas e uma agenda de status por ativo (60 s): o estado observado (`reachable`, `auth_failed`, `unreachable`) vem da sonda do AGENT.
- Coletas de configuração e agendas de configuração (5 min) e de fatos (10 min) executadas pelo AGENT contra as personas; versões de configuração; **uma mudança de configuração real** (VLAN 121 na persona de escrita, com preview, confirmação com TOTP e leitura de volta) que gera a segunda versão e o diff.
- Duas políticas de conformidade (Telnet desabilitado, crítica; NTP configurado) avaliadas pelo SERVER sobre o que o AGENT coletou, com resultados `compliant`/`violation`/`insufficient_data`.
- **Alertas disparados de fato**: `critical_violation` (a persona Huawei mantém o Telnet ligado), `auth_failure` e `collection_failing` (o ativo de senha errada).
- Cinco ligações de topologia **manuais** (ver limites), uma conta de serviço de exemplo (`integracao-leitura (teste)`, leitura) e a tela Manutenção (estado da instalação).

`smoke` depois do `full` também confere as telas da organização e mostra quantos itens cada uma carrega; `status` inclui o AGENT e o NTS. Depois de reiniciar o Windows, `up` religa SERVER, WEB, NTS e AGENT (as personas: `full` ou `lab`).

**Contorno de porta (laboratório, não é mudança de produto).** A coleta SSH usa a porta do **modelo** (ou 22; `Tarantula-AGENT/src/jobs.rs`, `assignment.port` é 0) e o inventário **não tem porta de gerência por ativo**; as personas só existem em `127.0.0.1:16xxx`. Por isso o `full` publica, por persona, uma variante `lab.*` do modelo do catálogo com a porta da persona (`tarantula-server models publish`; a sonda de status já aceita porta por agenda). Opção de produto para decisão do responsável, **não feita**: porta de gerência por ativo (campo do inventário repassado em `JobAssignment.port`), que dispensaria as variantes. **Atualização (07-T20):** o ativo já tem `management_port` (API, CLI/TUI e tela de dispositivo; o SERVER a entrega em `JobAssignment.port` e no pacote offline) e o AGENT a usa; as variantes `lab.*` deixam de ser necessárias quando o `full` passar a gravar `management_port` nos ativos (ver `docs/arquitetura/ond07/07-T20-porta-gerencia-enable.md`).

**Limites do `full` (honestos):**

- **Cisco IOS não coleta**: o cofre do AGENT não entrega `enable_secret` (`Tarantula-AGENT/src/vault.rs`, `enable_secret: None`), o modelo exige o enable e a coleta falha em `missing_credential`. O ativo só tem status. **Atualização (07-T20):** a credencial aceita `enable_secret` e o AGENT o entrega ao modelo; falta o `full` gravá-lo na credencial do ativo Cisco (e a persona aceitar o enable).
- **Descoberta e verificador de portas não rodam aqui**: o escopo de descoberta e a verificação de porta só aceitam endereços privados RFC 1918/CGNAT fora da lista de negação fixa, e a lista nega o loopback (`range_denied`); as personas só têm loopback (portas publicadas pelo Podman). Exigiria um perfil de laboratório no produto (decisão do responsável) ou um AGENT Linux dentro da rede das personas.
- **SNMP/LLDP não funciona**: o Podman do Windows (WSL) não encaminha UDP para o host (`snmp_timeout`), então não há vizinhos descobertos; a topologia tem ligações **manuais** (fonte `manual`).
- **Terminal remoto: o caminho da WEB ao SERVER funciona, a sessão com equipamento não** (ver "Terminal remoto" abaixo): o AGENT recusa abrir SSH em loopback/porta diferente de 22 (`refused_address`).
- Os ativos de persona são TCP/SSH; REST das personas (token e pino TLS) e SNMP não foram ligados.
- Windows e loopback apenas; o AGENT é o binário `dev` do perfil de desenvolvimento, com a hora vinda do NTS de laboratório (o relógio do próprio Windows).
- Grants de operação, agendas e autorizações têm validade (30-60 dias): se a coleta agendada parar, rode `full` de novo.
- A pasta de artefatos, a de exportação Git e o estado do AGENT recebem ACL só do usuário atual (`icacls`), porque o SERVER recusa raiz de artefatos que o grupo Users do Windows consegue escrever e `C:\Repositórios` herda essa escrita.

## Terminal remoto (v1, somente leitura, DEC-137) no ambiente local

O que o `full` prepara: a **URL pública da instância** (`PATCH /api/v1/instance`, `public_url = http://127.0.0.1:<porta pública da WEB>`; o SERVER só aceita o `Origin` do WebSocket igual a ela), o proxy acima, o ativo `sim-lab-pty` (persona SSH **com PTY**, `127.0.0.1:16238`, só status e terminal; não coleta, como o Cisco, por causa do `enable`), um perfil de credencial **diferente** do de coleta (o SERVER exige credenciais disjuntas) declarado como somente leitura pelo `dev.orgadmin` (com o TOTP dele) e a chave de host aprovada (o `full` registra a chave **atual** da persona: depois de `lab_sim.py up` recriar um contêiner, rodar `full` de novo aprova a chave nova). O operador `dev.operador` já tem o grant `terminal.open`.

O que foi provado (16/11/2026, pelo navegador, `shots --terminal-only`): login real como `dev.operador`; aba Terminal do ativo; ticket emitido pelo SERVER; WebSocket aberto **pelo proxy** (`/api/v1/terminal/ws`) com `Origin` aceito; o SERVER entregou a abertura ao AGENT pelo canal mTLS. **O que não funciona**: o AGENT responde `refused_address` e a tela mostra "Recusada pelo AGENT". Causa (código, não configuração): `Tarantula-AGENT/src/supervisor.rs` monta o terminal com `TargetPolicy::production()`, que nega loopback (`127.0.0.0/8`, lista fixa) e só aceita a porta 22; as personas só existem em `127.0.0.1:16xxx`. A política de laboratório (`TargetPolicy::lab_loopback()`) só existe em testes e na feature `diagnostics` e não está ligada ao binário. Para ver saída de terminal real é preciso, por decisão do responsável, **um perfil de laboratório no AGENT** (como o da descoberta, `range_denied`) ou um AGENT Linux dentro da rede `tarantula-sim-net` (alvo `10.x:22`). Não feito: seria mudança de produto.

## `shots`: prova visual das telas

`python -X utf8 tools/dev_up.py shots [--out PASTA] [--terminal-only]` (com o ambiente `full` de pé): faz **login real no navegador** (Chromium do Playwright já instalado em `Tarantula-WEB/node_modules` e `%LOCALAPPDATA%\ms-playwright`; sem dependência nova; precisa de `node` no PATH) como `dev.admin`, abre cada tela navegável (menu lateral, Configurações, detalhe de ativo, alerta e política) e clica em **cada aba interna** (`role="tab"`), em 1440x900. A saída (padrão `.shots/` na raiz, ignorada pelo Git; `--out` muda) tem um PNG por tela/aba (`NN-tela[--aba-x].png`, mais `-full.png` quando a página rola), `results.json` e `relatorio.md`, com, por tela: URL, status HTTP, erros de console, respostas HTTP >= 400, se há estado vazio (linha começando com "Nenhum...", "Sem dados", "Ainda não há"), as listas que a página trouxe do SERVER e o PNG; e as listas "telas com erro" e "telas ou abas com estado vazio". O ensaio do terminal (`dev.operador`, `sim-lab-pty`) entra no fim do relatório. As credenciais vêm de `.local/dev/segredos.json`, vão ao Node só por variável de ambiente e nunca são impressas ou gravadas na saída. É prova de **renderização e de ausência de erro técnico**, não de fidelidade visual (compare com o mockup à parte). A detecção de "vazio" e de "aviso" é por texto: confira o PNG antes de concluir que uma tela está quebrada.

Rodar as ferramentas de um worktree sobre o ambiente de outro checkout: `TARANTULA_DEV_ROOT=<raiz do checkout com .local/dev, vendor e node_modules>`.

## Limites

- **Dados de teste e HTTP puro em loopback.** Nada aqui prova produção, TLS, proxy, desempenho, escala nem Windows Server/Ubuntu.
- **Terminal remoto**: ver a seção própria abaixo. Sem `full` (AGENT), a tela do terminal abre sem sessão real.
- **Só `up`/`lab` não têm canal de AGENTs** (sem coleta, descoberta, escrita em equipamento nem topologia); o `full` liga o canal e o AGENT, com os limites da seção `full`.
- Binários em perfil `dev` (sem otimização): login e hash Argon2id são mais lentos que em produção. `php -S` atende uma requisição por vez.
- NATS e PostgreSQL sem TLS e sem autenticação de rede forte: aceitável só porque ficam em `127.0.0.1` de uma máquina de desenvolvimento.
- O que foi **provado** ao criar o ambiente (16/11/2026, esta máquina): `up` do zero e repetido, `down` e `up` com os dados mantidos, `down --purge` e `up` de novo; `/healthz/ready` 200 (`messaging: ok`); login do administrador pela WEB (POST `/login` com CSRF e TOTP) e GET de 5 telas principais mais as telas da organização de laboratório, todas 200 com página Inertia. **Não provado**: renderização autenticada num navegador (as credenciais ficam numa pasta que a configuração do agente de IA deste projeto não deixa ler; só a tela de login foi aberta no navegador embutido, sem erro no console), fidelidade visual, e qualquer fluxo de escrita.

## Problemas comuns

- **Porta ocupada**: `up` aborta dizendo qual; libere-a ou rode `down --purge` e `up` (escolhe outra).
- **Depois de reiniciar o Windows**: `up` religa os contêineres e sobe SERVER e WEB; os dados persistem.
- **"há dados de um ambiente anterior sem os segredos correspondentes"**: perdeu `.local/dev/segredos.json`; `down --purge` e `up` recomeçam limpos.
- **Login recusado com TOTP**: o passo de 30 s já foi usado; espere a virada e rode `totp` de novo.
- **Ver o que aconteceu**: `logs server`, `logs web`, `logs pg`, `logs nats`.
