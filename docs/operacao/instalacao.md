# Instalação

Parte de [docs/operacao](README.md). Instalação própria, para várias organizações (DEC-013, DEC-041). Os artefatos são **sem assinatura e não destinados à distribuição**, versão `0.1.0` (SemVer 0.x até o aceite G5; 1.0.0 só depois: DEC-133, P-72). Leia a matriz abaixo antes de escolher o caminho: o que foi provado, e onde, está em [compatibilidade.md](compatibilidade.md).

## Escolha do caminho

| Componente | Ubuntu 24.04 | Ubuntu 26.04 | Contêiner Linux (OCI) | Windows Server 2025 | Windows 11 Pro |
|---|---|---|---|---|---|
| SERVER | `.deb` | `.deb` | imagem do SERVER | **sem instalador nem serviço** (o `.msi` está bloqueado: DEC-133) | fora da matriz do SERVER |
| AGENT | `.deb` | `.deb` | não se aplica | **sem instalador nem serviço**; só `tarantula-agent run` em primeiro plano | idem |
| WEB | **imagem OCI** (o `.deb` não instala: PHP 8.3 < 8.4.1, DEC-134 e) | `.deb` | imagem da WEB (entrega primária, DEC-133) | fora da matriz | fora da matriz |

"Provado" significa **em contêiner**: nenhuma combinação foi homologada em máquina nativa (P-70, DEC-133; veja [compatibilidade.md](compatibilidade.md)). Windows: o que existe e o que não existe está em [Windows](#windows).

**Atalho para Ubuntu Server 26.04 (o padrão de servidor):** o guia [ubuntu-26-04-servidor.md](ubuntu-26-04-servidor.md) leva do zero ao ar e o assistente `tarantula setup` ([comando-tarantula.md](comando-tarantula.md#tarantula-setup)) automatiza o que é seguro automatizar nas seções abaixo (PostgreSQL e papéis, NATS, chaves, `server.env`/`web.env`, `migrate`, site TLS, serviços); o `bootstrap` continua manual e interativo. O pacote `tarantula-server` instala também o comando de operação em `/usr/sbin/tarantula` (o cliente da API continua em `/usr/bin/tarantula`).

## Pré-requisitos comuns

- **PostgreSQL**: foi provado o 18.6 (imagem `postgres:18.6`), em banco descartável. Versões e implantação de produção continuam por especificar; não há prova de outra versão.
- **NATS JetStream** (2.15.1 provado): opcional para subir (sem `TARANTULA_NATS_URL` a mensageria fica indisponível e `ready` mostra `messaging`); `nats://` só para loopback, `tls://` para outro host.
- **Proxy TLS do operador** na frente da WEB e do canal público: o REST do SERVER só escuta em loopback e a WEB exige `APP_URL` com `https://` em produção (DEC-104).
- **Lista de senhas bloqueadas assinada** (do release) e a **chave pública Ed25519** dela (64 hex, não é segredo): sem elas o SERVER não sobe e o `bootstrap` falha fechado. O pacote **não** traz a lista real e o repositório só tem fixture de teste; de onde o release a publica **não está definido** (DEC-133: licença, certificados e repositório remoto são do responsável).
- **Relógio e tempo**: o AGENT precisa que o relógio do host esteja dentro da validade do certificado do servidor NTS na partida (`docs/desenvolvimento/agent-tempo.md`); fora disso ele fica sem hora confiável e retoma sozinho quando o relógio é corrigido.
- **Segredos**: cada chave do SERVER tem 64 hexadecimais e as chaves precisam ser **diferentes entre si**. Gere cada uma assim (comando do `README.Debian` do pacote):

```bash
head -c 32 /dev/urandom | od -An -tx1 | tr -d ' \n' > /etc/tarantula-server/secrets/totp_key
```

### Papéis do PostgreSQL (feitos uma vez, por um administrador do banco)

O SERVER **não cria** papéis nem banco. O SQL abaixo é o que o exemplo de composição executa (`packaging/oci/compose/postgres-init.sh`), com as senhas trocadas por marcadores. Nenhum papel do Tarântula é `SUPERUSER`, `BYPASSRLS` nem `CREATEROLE`; o SERVER recusa um login de runtime com esses privilégios.

```sql
CREATE ROLE tarantula_runtime NOLOGIN;
CREATE ROLE tarantula_recovery NOLOGIN NOSUPERUSER NOCREATEDB NOCREATEROLE NOREPLICATION NOBYPASSRLS;
-- dono do schema: só `migrate` usa (TARANTULA_MIGRATION_DATABASE_URL)
CREATE ROLE tarantula_owner LOGIN NOSUPERUSER NOCREATEDB NOCREATEROLE NOBYPASSRLS PASSWORD 'TROQUE-A-SENHA-DO-DONO';
-- login do serviço (TARANTULA_DATABASE_URL)
CREATE ROLE tarantula_app LOGIN NOSUPERUSER NOCREATEDB NOCREATEROLE NOBYPASSRLS PASSWORD 'TROQUE-A-SENHA-DO-RUNTIME' IN ROLE tarantula_runtime;
-- login do console de recuperação (TARANTULA_RECOVERY_DATABASE_URL); não pode registrar parâmetros de SQL
CREATE ROLE tarantula_console LOGIN NOSUPERUSER NOCREATEDB NOCREATEROLE NOREPLICATION NOBYPASSRLS PASSWORD 'TROQUE-A-SENHA-DO-CONSOLE' IN ROLE tarantula_recovery;
ALTER ROLE tarantula_console SET log_statement = 'none';
ALTER ROLE tarantula_console SET log_parameter_max_length = 0;
ALTER ROLE tarantula_console SET log_parameter_max_length_on_error = 0;
ALTER DATABASE tarantula OWNER TO tarantula_owner;
GRANT CREATE, CONNECT ON DATABASE tarantula TO tarantula_owner;
```

(O nome do banco, `tarantula`, é o do exemplo; a senha do exemplo só aceita `[A-Za-z0-9._~+=/-]`.) Mantenha desligado, para o login do console e para o servidor inteiro, qualquer registro de parâmetros de SQL (`log_statement` `all`/`mod`, `log_min_duration_statement`, `pgaudit` com `log_parameter`): um candidato de recuperação negado ainda é um parâmetro (`Tarantula-SERVER/README.md`, "Registro de parâmetros").

## SERVER por `.deb` (Ubuntu 24.04 e 26.04)

O pacote instala `/usr/bin/tarantula-server`, `/usr/bin/tarantula` (CLI e TUI), a unidade `tarantula-server.service` e `/etc/tarantula-server/server.env`. **Não** inicia o serviço, **não** aplica migrações e **não** cria segredos nem banco. Dados e segredos nunca são apagados por `remove` nem por `upgrade`. Diretórios: `/etc/tarantula-server` (0750 root:tarantula-server), `/etc/tarantula-server/secrets` (arquivos 0640), `/var/lib/tarantula-server` (0750; `artifacts/` e `data/` separados). Logs só no journald.

1. **Obter o pacote.** Os `.deb` saem de `python -X utf8 tools/package_oci.py build` seguido de `python -X utf8 tools/package_deb.py build` (exige Podman) e ficam em `.local/package/debs/<versão>/`. Instale com `apt install ./<arquivo>.deb` (o `apt` resolve as dependências; o nome exato do arquivo não é fixado aqui: veja a pasta).
2. **Segredos** em `/etc/tarantula-server/secrets` (root:tarantula-server, 0640): `database_url` (login `tarantula_app`) e `totp_key` (obrigatórios) e, se usar: `credential_key`, `package_signing_key`, `recording_key` (opcionais: ausente = funcionalidade desligada; presente e inválida = o SERVER não sobe), `artifact_key` e `pki_key` (canal de AGENTs). Em `server.env` os segredos entram como `NOME_FILE=caminho` (por exemplo `TARANTULA_TOTP_KEY_FILE=/etc/tarantula-server/secrets/totp_key`).
3. **Lista de senhas assinada e chave pública** em `server.env` (`TARANTULA_PASSWORD_BLOCKLIST_PATH`, com o `.sig` ao lado, e `TARANTULA_PASSWORD_BLOCKLIST_PUBLIC_KEY`).
4. **Conferir a configuração** (com o ambiente do serviço); deve sair 0:

```bash
tarantula-server config check
```

5. **Migrar, uma vez**, com a credencial do **dono do schema em arquivo** (a URL com senha nunca vai na linha de comando: apareceria em `ps` e no histórico):

```bash
install -m 0600 -o root -g root /dev/null /etc/tarantula-server/secrets/migration_database_url
TARANTULA_SECRET_ENV=TARANTULA_MIGRATION_DATABASE_URL TARANTULA_MIGRATION_DATABASE_URL_FILE=/etc/tarantula-server/secrets/migration_database_url /usr/lib/tarantula-server/entrypoint.sh /usr/bin/tarantula-server migrate
```

   Edite o arquivo antes (`postgres://tarantula_owner:SENHA@host/banco`, 0600 root:root: o grupo do serviço não o lê). O serviço nunca recebe essa credencial; o pacote não roda a migração.
6. **Criar o primeiro administrador** (`bootstrap`, abaixo) e então `systemctl enable --now tarantula-server`.
7. **Proxy TLS** na frente (a WEB do mesmo host fala com `TARANTULA_SERVER_BIND`, padrão `127.0.0.1:8080`).

Provado (contêiner, systemd real): a unidade sobe sandboxada, `ready` dá 200, o processo roda como `tarantula-server` sem privilégios novos e sem capacidades, `kill -9` é seguido de reinício automático, e o upgrade com o serviço ativo o deixa **parado**. **Não** provado: `bootstrap` pelo pacote (exige terminal interativo e o mesmo ambiente do serviço; "não exercitado neste pacote"), ensaio de 30 dias e Ubuntu nativo. Detalhes: `docs/arquitetura/ond07/07-T2-deb.md`.

## AGENT por `.deb` (Ubuntu 24.04 e 26.04)

O pacote instala `tarantula-agent`, a unidade e um `agent.toml` **modelo inválido de propósito**: `tarantula-agent check` recusa o arquivo (saída 3) até você preencher. Ele **não** cria o segredo mestre, **não** inscreve o AGENT e **não** inicia o serviço. O estado fica em `/var/lib/tarantula-agent` (modo **0700**: o AGENT recusa qualquer acesso de grupo ou outros).

1. **Segredo mestre** (32 bytes aleatórios, cifrados para este host pelo systemd):

```bash
head -c 32 /dev/urandom | systemd-creds encrypt --name=tarantula-agent-master-key - /etc/tarantula-agent/master-key.cred
```

2. Edite `/etc/tarantula-agent/agent.toml` (`instance_id` = 32 hex **aleatórios e únicos por AGENT**; `server.uri`, `server.name`, `server.root_certificate`, `[time]`, uma tabela `[[organizations]]` por organização) e coloque `ca.pem` ao lado. Valide:

```bash
tarantula-agent check --config /etc/tarantula-agent/agent.toml
```

3. **`init` e `enroll`** rodam como o usuário do serviço, com a credencial carregada e o serviço **parado**. O token de inscrição entra por stdin ou arquivo 0600, **nunca por argumento** (veja [Inscrição de AGENT](#inscrição-de-agent)):

```bash
systemd-run --wait --pipe -p User=tarantula-agent -p LoadCredentialEncrypted=tarantula-agent-master-key:/etc/tarantula-agent/master-key.cred /usr/bin/tarantula-agent init --config /etc/tarantula-agent/agent.toml
```

4. `systemctl enable --now tarantula-agent`. Descoberta ICMP sem privilégio exige o grupo do usuário dentro de `net.ipv4.ping_group_range` (sysctl do host; o pacote não o altera).

**Upgrade:** o serviço é parado e **religado pelo pacote se estava ativo** (o AGENT continua coletando e guardando offline, DEC-014); se estava parado, continua parado. Provado com um `systemctl` de mentira, **não** sob systemd real. Campos do `agent.toml`, códigos de saída e o serviço de desenvolvimento: `docs/desenvolvimento/agent-servico.md`.

## WEB por `.deb` (somente onde o PHP é 8.4.1 ou superior: Ubuntu 26.04)

`tarantula-web` depende de nginx, `php-fpm` (>= 2:8.4) e extensões; **não instala no Ubuntu 24.04** (PHP 8.3): ali use a [imagem OCI](#imagem-oci-compose). O pacote traz a aplicação só leitura em `/usr/share/tarantula-web`, o `/etc/tarantula-web/web.env` (conffile 0640 root:tarantula-web, guarda a `APP_KEY`), um **pool PHP-FPM próprio** (`tarantula-web.service`, usuário `tarantula-web`, não o `www-data`) e um site nginx **não habilitado**. O estado gravável (SQLite local de sessões e cache, storage, logs) fica em `/var/lib/tarantula-web`; o `postinst` migra só esse SQLite local.

1. Edite `web.env`: `APP_KEY` (obrigatória; `APP_KEY=base64:$(openssl rand -base64 32)`; vazia = a aplicação responde 500, falha fechada), `APP_URL` (**https**, URL pública do proxy TLS), `TARANTULA_SERVER_URL` (o SERVER do mesmo host), `TRUSTED_PROXIES` (veja [Proxy TLS da WEB](#proxy-tls-da-web)).
2. Suba o pool e habilite o site (comandos do aviso do próprio `postinst`):

```bash
systemctl enable --now tarantula-web
ln -s /etc/nginx/sites-available/tarantula-web /etc/nginx/sites-enabled/tarantula-web && nginx -t && systemctl reload nginx
```

O site fala **HTTP só em `127.0.0.1:8081`**; o TLS é do proxy do operador. O upgrade reinicia só o pool próprio, nunca o `php-fpm` do Ubuntu. Provado (contêiner Ubuntu 26.04, PHP 8.5.4): instalação, pool sob systemd real, `/up` 200, cabeçalhos de segurança, `remove`/`purge`. A WEB só adapta chamadas e sessão: **toda decisão de autorização é do SERVER** (DEC-034).

### Proxy TLS da WEB

- `APP_URL` precisa ser `https://` em produção, senão `/up` responde 500 (DEC-104).
- Preencha `TRUSTED_PROXIES` com o IP ou CIDR do proxy TLS que fala com o nginx da WEB (DEC-101, DEC-104). **Sem isso o limite de login por IP vira global e não há HSTS** (achado F6 de [seguranca-global.md](../desenvolvimento/homologacao/seguranca-global.md)). O proxy deve **sobrescrever** `X-Forwarded-For`, `X-Forwarded-Proto` e `X-Forwarded-Port`, nunca repassar os do cliente.
- **A busca global leva o texto em `?q=`.** Nenhum log de acesso na frente da WEB pode registrar a query string: o nginx do pacote registra `$uri` (caminho sem a query), e o seu proxy precisa fazer o mesmo (`$request` e `$request_uri` não). Exemplo nginx de `docs/arquitetura/ond07/07-T15-busca-global.md`:

```nginx
log_format sem_query '$remote_addr [$time_local] "$request_method $uri" $status $body_bytes_sent';
access_log /var/log/nginx/access.log sem_query;
```

  Apache: `LogFormat` com `%U` (nunca `%r` nem `%q`); HAProxy: `%HP` em vez de `%r`/`%HU`; balanceadores de nuvem: desligar o registro da URL completa.
- **Importação de CSV (corpo do pedido).** O nginx da WEB já aceita `client_max_body_size 3m;`, acima do limite da aplicação; o seu proxy TLS da frente precisa de pelo menos o mesmo (o padrão do nginx, `1m`, recusa o CSV com 413 antes de chegar à WEB). O site que o `setup` gera já o traz.
- **Terminal remoto (WebSocket, 07-T17).** O nginx da WEB (o do `.deb` e o da imagem) já encaminha **somente** `/api/v1/terminal/ws` ao SERVER (`127.0.0.1:8080`, loopback: no OCI a WEB divide o espaço de rede do SERVER). O **seu proxy TLS da frente** tem de repassar `Upgrade` e `Connection: upgrade` desse caminho, manter o tempo de leitura acima de 660 s e **não reescrever o `Origin`** (o que o navegador envia tem de chegar ao SERVER como está): o SERVER recusa um `Origin` que não seja a URL pública da instância (`403 origin_not_allowed`). Se mudou `TARANTULA_SERVER_BIND`, ajuste a porta do `proxy_pass` no nginx. Provado só em sintaxe (`nginx -t`), não com tráfego. Passo obrigatório depois do `bootstrap`: [URL pública da instância](#url-pública-da-instância-terminal-remoto).

## Imagem OCI (compose)

Imagens `tarantula-server` e `tarantula-web` (versão `0.1.0`), construídas por `python -X utf8 tools/package_oci.py build all`. **Usuário não-root** (uid 10001), FS raiz somente leitura (estado só em volumes e `/tmp` em tmpfs), nenhum segredo em `ENV`, `healthcheck` (SERVER: `GET /healthz/ready` em loopback; WEB: `/up`). O exemplo `packaging/oci/compose/compose.yaml` sobe SERVER, WEB, PostgreSQL e NATS.

**Ressalvas que mudam a decisão:** (1) o `compose.yaml` **não foi executado** (não havia provedor compose); só há conferência estática e a topologia foi exercitada como pod; (2) por limites do produto, WEB e NATS **dividem o espaço de rede do SERVER** e alcançam o PostgreSQL pela rede (a credencial é que protege o banco: veja [seguranca-e-limites.md](seguranca-e-limites.md)); (3) a única porta publicada é a da WEB, em `127.0.0.1:8081`, e o canal de AGENTs (7443 e 7444) está comentado e desligado.

Roteiro (todos os comandos de `packaging/oci/compose/` e do `env.example`):

```bash
sh gen-secrets.sh
cp env.example .env
```

- `gen-secrets.sh [diretório]` cria `./secrets` (diretório 0700, arquivos 0444) com valores **aleatórios**, fora do Git, e **recusa sobrescrever**: perder as chaves inutiliza os segredos já gravados; guarde uma cópia **fora do host**, junto do backup.
- No `.env` preencha `TARANTULA_PASSWORD_BLOCKLIST_PUBLIC_KEY` (obrigatória), `TARANTULA_PUBLIC_URL` (https; **só** os links das notificações: não é o `Origin` do terminal, veja [URL pública da instância](#url-pública-da-instância-terminal-remoto)) e `TARANTULA_TRUSTED_PROXIES`. Coloque a lista assinada (`passwords.txt` e `passwords.txt.sig`) em `./blocklist`.
- **Migração** por contêiner de uso único (perfil `migrate`, com a credencial do **dono** do schema, que o serviço nunca recebe). A invocação exata do compose **não foi exercitada**; o `env.example` cita `podman compose run --rm migrate tarantula-server config check` para conferir a configuração.
- **`bootstrap`** (primeiro administrador) precisa de terminal interativo e do mesmo ambiente do serviço; a forma exata do comando compose **não está confirmada** (o `exec` num contêiner ativo não passa pelo entrypoint que converte `NOME_FILE` em `NOME`).
- Para ligar o canal de AGENTs, siga os comentários do `env.example` (`TARANTULA_AGENT_BIND`, certificado e chave, CA do operador **ou** PKI gerenciada, `TARANTULA_ENROLL_BIND`) e publique as portas.

## Windows

**O que existe:** os binários `tarantula-agent` e `tarantula-server` compilam e rodam no Windows (serviço do SCM na subseção abaixo); `run` trata Ctrl+C, Ctrl+Break, fechamento do console e desligamento do sistema; o segredo mestre é protegido por **DPAPI** (`init` cria `master-key.dpapi` na conta que executará o AGENT; `run` nunca cria nem substitui o segredo mestre). Execute `init` e `run` com a **mesma conta**. A CLI `tarantula` roda no Windows (credencial armazenada com DPAPI).

```powershell
tarantula-agent init --config C:\ProgramData\Tarantula\agent.toml
Get-Content -Raw token.txt | tarantula-agent enroll --config C:\ProgramData\Tarantula\agent.toml --token-stdin
tarantula-agent run --config C:\ProgramData\Tarantula\agent.toml
```

(Os caminhos do exemplo são ilustrativos; o `state_dir` e o `root_certificate` precisam ser caminhos absolutos que o validador aceita. Apague `token.txt` logo depois: o token é de uso único, mas vale até expirar.)

### Serviço do Windows (SCM)

Para rodar como serviço (partida automática com o sistema, reinício em falha), use `service` no próprio executável, num PowerShell **elevado** (criar serviço exige Administrador). `tarantula-agent` e `tarantula-server` têm os mesmos verbos; o nome padrão do serviço é o do executável (`--name` troca). **Instale o binário antes num diretório que só Administradores gravam** (por exemplo `C:\Program Files\Tarantula\`): o `install` recusa um executável, ou o diretório dele, que dê escrita ou exclusão a alguém fora de SYSTEM, Administradores e TrustedInstaller (quem pudesse trocar o binário viraria a conta do serviço).

```powershell
# AGENT: a conta do serviço é a virtual NT SERVICE\tarantula-agent. O state_dir da configuração NÃO deve existir
# (o install o cria já protegido) ou deve existir VAZIO e de dono SYSTEM/Administradores.
tarantula-agent service install --config C:\ProgramData\Tarantula\agent.toml
tarantula-agent service init                 # cria o segredo mestre (DPAPI) COMO a conta do serviço
# coloque o token de inscrição (uso único) em <state_dir>\enroll.token (só Administradores gravam ali)
tarantula-agent service enroll               # a conta do serviço lê o arquivo, inscreve e o APAGA
tarantula-agent service start
tarantula-agent service status               # running ou stopped, com o código de saída
tarantula-agent service stop
tarantula-agent service uninstall            # remove o serviço, sem apagar dados nem ACL

# SERVER (Windows Server 2025): variáveis de ambiente num arquivo CHAVE=VALOR (segredos!) e um diretório de dados
tarantula-server service install --env-file C:\ProgramData\Tarantula\server.env --data-dir C:\ProgramData\Tarantula\server
tarantula-server service start
```

O que o `install` faz: registra o serviço (**partida automática**; conta **`NT SERVICE\<nome>`** por padrão, sem senha e sem privilégios de SYSTEM; `--account` aceita outra conta embutida ou gMSA, nunca senha); configura **reinício em falha** (30 s, 2 min e 10 min, o último repetido; o contador zera após 1 dia sem falha; saída com erro também conta); e protege o `state_dir` e a configuração do AGENT (ou o `--data-dir` e o `--env-file` do SERVER): **DACL protegida (sem herança) só com SYSTEM, Administradores e o SID do próprio serviço** (`NT SERVICE\<nome>`, nunca o da conta que ele usa), **dono SYSTEM ou Administradores** e **diretório pai que não-administradores não possam substituir nem apagar** (criar subpastas, como o `C:\ProgramData` permite, não conta). O diretório é criado **já com dono e DACL** (`CreateDirectoryW` com descritor de segurança), nunca existe herdado nem por um instante. Antes de criar o serviço o `install` **recusa**: executável ou diretório dele graváveis por terceiros; caminho existente de dono diferente de SYSTEM/Administradores (`icacls <caminho> /setowner Administrators`); diretório existente **não vazio**; pai inseguro; e, no SERVER, `TARANTULA_PKI_DIR` ou `TARANTULA_ARTIFACT_DIR` no `--env-file` que não sejam caminhos absolutos **dentro do `--data-dir`** (a ACL só cobre esse diretório; coloque-os lá). Se a ACL falhar depois de criado, o serviço é removido. A mesma regra (DACL, dono e pai, mais os dois diretórios do SERVER) é **conferida em todo arranque**; qualquer desvio impede a subida (saída `14`, no Event Log). Os SIDs são comparados em forma binária, não pelo texto SDDL. É o equivalente da recusa do Linux a diretório acessível por grupo/outros.

Como roda: o SCM inicia `run --service` (AGENT) / `serve --service` (SERVER); Stop e desligamento do sistema seguem **o mesmo caminho de encerramento limpo** do Ctrl+C/SIGTERM (`stop_signal_received` com `signal=SCM_STOP`), e o checkpoint do SCM anda enquanto o encerramento durar. Esses dois comandos **só funcionam sob o SCM** (em primeiro plano use `run`/`serve`). Logs: stderr/stdout vão para **`service.log`** no `state_dir` (AGENT) ou no `--data-dir` (SERVER), uma geração anterior em `service.log.1` ao passar de 10 MiB [fonte: Tarantula-SERVER/crates/winsvc/src/logging.rs "ROTATE_AT_BYTES: u64 = 10 * 1024 * 1024"]; o ciclo de vida (iniciado, parado, falha com código) vai também ao **Event Log** (Application, fonte = nome do serviço; sem arquivo de mensagens registrado, o texto aparece como "string de inserção").

Notas:
- **DPAPI é por conta.** O segredo mestre do AGENT só abre na conta que o criou; por isso `service init` e `service enroll` iniciam o serviço **uma vez** com um argumento de partida (`--init-master-key` / `--enroll`; não ficam na configuração), fazem a tarefa sob `NT SERVICE\<nome>` e param. O **token nunca vai em argumento**: `service enroll` lê `<state_dir>\enroll.token` (diretório já protegido) e **apaga o arquivo depois da tentativa**, com sucesso ou não (o token é de uso único; recopie para tentar de novo). Não rode `init`/`enroll` do prompt para um AGENT que será serviço. `time reset-anchor` também abre o segredo: rode-o como a conta do serviço (sem atalho hoje).
- A conta do serviço precisa **ler** o executável; o `install` não altera o executável. A configuração do AGENT passa a ser legível só por SYSTEM, Administradores e o serviço (edite-a como Administrador).
- O **`--env-file` do SERVER** não é expandido nem aceita aspas (`CHAVE=VALOR`, `#` comenta); `*_FILE` do contêiner não se aplica. Ele guarda segredos: a ACL restrita é obrigatória e não é negociável. O SERVER no Windows continua só em loopback (`TARANTULA_SERVER_BIND`).
- Event Log e `service.log` não substituem o `/metrics` nem o envio de logs do AGENT ao SERVER.

**Provado e não provado.** Provado (testes, `cargo test -p tarantula-winsvc`): parse dos verbos e flags; DACL montada; regras de ACL sobre SIDs binários (terceiro, herança, DACL nula, dono errado, ACE de tipo desconhecido, `LocalService` não é o SID do serviço); regras de executável e pai (leitura passa, escrita/exclusão não); diretório não vazio recusado; criação com dono e DACL e restrição de arquivo num diretório real do Windows. **Não provado** neste ambiente: o ciclo contra o SCM real (`install`, `init`, `enroll`, `start`, `stop`, `uninstall`), o reinício em falha, a criação com dono Administradores e `icacls` do resultado, que exigem PowerShell elevado (comando da prova em `docs/arquitetura/ond07/07-A5-servico-windows.md`); **nenhuma prova em Windows Server 2025** (Core ou Desktop Experience).

**O que NÃO existe:** **não há `.msi`**: o instalador depende de o responsável aceitar o EULA do WiX (DEC-133) e a tarefa 07-T3 não foi executada; `--token-file` do `enroll` em primeiro plano **não confere a ACL** (use `--token-stdin`); a WEB em Windows está fora da matriz (DEC-133). Sem `service install`, um `run` em primeiro plano **não reinicia sozinho**.

## Primeira subida

Ordem obrigatória: papéis e banco, segredos, `config check`, **`migrate`**, **`bootstrap`**, subir o serviço.

### `migrate`

`tarantula-server migrate` (sem argumento) aplica as migrações com `TARANTULA_MIGRATION_DATABASE_URL` (dono do schema) e imprime `Tarantula SERVER migrations are up to date.`. `migrate status [--json]` só lê; `migrate plan [--json]` só lê e dá o veredito (`up_to_date`, `upgrade_pending`, `schema_ahead`, `blocked`, `unknown`). Pare o SERVER antes de migrar: algumas migrações reescrevem tabelas sob `ACCESS EXCLUSIVE` (`Tarantula-SERVER/README.md`). Migração aplicada é imutável (checksum); correção entra em migração nova.

### Primeiro administrador global (`bootstrap`)

```bash
tarantula-server bootstrap
```

Exige **terminal na entrada e na saída** (sem terminal falha antes do primeiro prompt, sem mostrar nada) e o mesmo ambiente do serviço (`TARANTULA_DATABASE_URL`, `TARANTULA_TOTP_KEY`, lista de senhas assinada e chave pública). Cria o administrador (login único por instalação, estável; e-mail opcional), mostra o **segredo TOTP uma vez** para o autenticador, pede o código de confirmação e gera o **material de recuperação** (`TARREC-...`, 160 bits), mostrado **uma única vez**: o console limpa a tela e exige que você redigite o material inteiro; só então grava administrador e material numa **única transação** (redigitação que não confere em 3 tentativas, ou falha do banco: nada é gravado). A senha passa pela política e pela lista assinada. **Se o `bootstrap` disser apenas que "já foi concluído", isso não confirma que o material exibido vale: confirme entrando com a conta (login), e se não funcionar use a recuperação.**

Custódia do material de recuperação: quem o possui, com acesso ao console, vira administrador global. Guarde-o **fora do SERVER** (cofre ou papel lacrado), anote quem o detém e gire-o (`tarantula-server rotate-recovery-material`) depois de restaurar um backup, trocar o custodiante, qualquer suspeita de exposição e qualquer uso em recuperação. Veja [runbooks.md](runbooks.md#recuperação-de-conta).

### Entrar na WEB e na CLI

Login com senha e TOTP. A CLI pede os dois por prompt mascarado (`tarantula login`; terminal obrigatório). O primeiro administrador global cria as organizações, os usuários e os vínculos; papéis fixos da v1: Administrador global, Administrador da organização, Operador e Leitor.

### URL pública da instância (terminal remoto)

Passo da primeira subida, **depois do `bootstrap` e do login**, feito por um Administrador global. O terminal remoto só abre se o `Origin` que o navegador envia for **exatamente** a URL pública da **instância** (esquema, host e porta que aparecem na barra de endereço; `https://x` e `https://x:443` são o mesmo; o caminho da URL é ignorado). Ela fica **no banco** (`instance_settings.public_url`), **não** em `TARANTULA_PUBLIC_URL` (esta só monta links de notificações). Sem ela, ou diferente do que o navegador mostra, o terminal responde `403 origin_not_allowed`.

- WEB: Configurações > Geral > URL pública (o texto de ajuda da tela explica que ela é o `Origin` aceito pelo terminal; para o terminal ela **vale**).
- CLI (revisão de `instance get` em `--if-match`):

```bash
tarantula instance get
tarantula instance set --if-match <revisão> --set public_url=https://tarantula.empresa.local
```

A mudança vale em até 30 s (o SERVER guarda a URL em memória por esse tempo). Isso **não** substitui o proxy do WebSocket acima.

## Inscrição de AGENT

Cada AGENT se inscreve **uma vez**, com um **grant de uso único** emitido por um administrador da organização (ou global). O token (`TARENR_` mais 64 hexadecimais minúsculos) é mostrado **uma só vez** e vale por padrão 1800 s (de 60 a 86400 s).

1. Emitir (a CLI grava o valor num arquivo novo `0600`, nunca em argumento nem na tela de um terminal sem terminal):

```bash
tarantula --organization MINHA-ORG agents enrollment-grants issue --set expires_in_seconds=1800 --secret-out /tmp/grant.token
```

   Se o grant se perder, revogue (`agents enrollment-grants revoke`) e emita outro: a repetição da mesma chave de idempotência devolve só metadados, sem o token.
2. No host do AGENT, com o serviço **parado** e `server.enroll_url` preenchida no `agent.toml` (sem ela o `enroll` sai com 3), por stdin (recomendado) ou arquivo absoluto:

```bash
tarantula-agent enroll --config /etc/tarantula-agent/agent.toml --token-file /tmp/grant.token
```

3. Códigos de saída do `enroll`: `0` inscrito; `2` uso errado (token no ambiente ou em argumento, `--token-stdin` com a entrada num terminal); `3` configuração inválida ou `enroll_url` ausente; `4` segredo mestre indisponível; `6` `root_certificate` inutilizável; `8` outro processo usa o `state_dir`; `9` já inscrito; `10` token recusado (inválido, expirado, revogado ou já usado: o servidor não distingue); `11` rede ou servidor indisponível; `12` pedido recusado ou resposta inválida; `13` servidor não confiável. Depois, `systemctl enable --now tarantula-agent`.

A âncora de confiança do `enroll` é **só** o `server.root_certificate` (CA do operador que assina o certificado de servidor do listener de inscrição), sem queda para as raízes do sistema. Confira o SHA-256 dessa CA com quem emitiu o token. O endpoint `POST /agent/v1/enroll` é um listener **separado** do gRPC, sem mTLS, por padrão em loopback.

## PKI dos AGENTs

Exatamente **um modo por instalação** (configurar os dois falha fechado; trocar de modo exige reinscrever todos os AGENTs):

| Modo | Quem emite | Configuração |
|---|---|---|
| `external` | CA do operador | `TARANTULA_AGENT_CLIENT_CA`, `TARANTULA_AGENT_TLS_CERT`, `TARANTULA_AGENT_TLS_KEY`; o AGENT apresenta o token no primeiro `AgentHello` |
| `managed` | o próprio SERVER, por uma intermediária restrita a certificados de cliente de AGENT | `TARANTULA_PKI_DIR`, `TARANTULA_PKI_KEY` (cifra a intermediária em repouso), `TARANTULA_ENROLL_BIND`, mais certificado e chave do canal; `TARANTULA_PKI_LEAF_DAYS` e `TARANTULA_PKI_RENEWAL_WINDOW_DAYS` ajustam a validade e a janela |

No modo `managed` a **raiz fica offline**: `init-root` e `sign-intermediate` rodam numa máquina fora do serviço; a chave da raiz **nunca** entra no processo `serve` nem em backup do SERVER. Ferramentas (`tarantula-server pki`, sem comando de emissão de folha: a folha só nasce pelo fluxo de grant):

```bash
tarantula-server pki init-root --dir /offline/pki-raiz
tarantula-server pki init-intermediate --dir /var/lib/tarantula-server/data/pki
tarantula-server pki sign-intermediate --root-dir /offline/pki-raiz --csr intermediate.csr.pem --out intermediate.cert.pem
tarantula-server pki import-intermediate --dir /var/lib/tarantula-server/data/pki --cert intermediate.cert.pem --root-cert root.cert.pem
tarantula-server pki status --dir /var/lib/tarantula-server/data/pki
```

Ordem: (1) `init-root`, **na máquina da raiz** (offline), gera `root.cert.pem` e `root.key.enc` (cifrada por senha, que entra por stdin); copie **só** `root.cert.pem` para o SERVER. (2) `init-intermediate`, **no SERVER**, gera a chave da intermediária (selada com `TARANTULA_PKI_KEY`) e o CSR (`intermediate.csr.pem` dentro de `--dir`). (3) `sign-intermediate`, **na máquina da raiz**, assina o CSR (`--days` opcional). (4) `import-intermediate`, no SERVER, valida `pathlen`, EKU, CA e a correspondência com a chave pendente. `pki status` mostra validades, serial e impressões digitais e **avisa da rotação**; `pki revoke <impressão digital em 64 hex minúsculos>` revoga um certificado (auditado com ator "console"). Provado: `docs/arquitetura/PKI-AGENT.md` e as suítes do SERVER, incluindo handshake mTLS real com folha gerenciada; **não** provado em máquina da matriz.
