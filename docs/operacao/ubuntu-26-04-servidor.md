# Servidor Ubuntu Server 26.04 LTS, do zero

Parte de [docs/operacao](README.md). Guia ponta a ponta para montar um **servidor Tarântula** (SERVER, WEB, PostgreSQL, NATS JetStream e, se quiser, um AGENT) em **Ubuntu Server 26.04 LTS**, o padrão de servidor da instalação própria (DEC-018, DEC-039, DEC-040). Complementa [instalacao.md](instalacao.md) (a matriz e os detalhes de cada pacote), [operacao.md](operacao.md) e [comando-tarantula.md](comando-tarantula.md) (referência do comando `tarantula` e do `setup`).

**Leia antes (honestidade).** O que este guia afirma como **provado** foi feito em **contêiner Ubuntu 26.04 com systemd real** (Podman), com **binários de mentira** no lugar do SERVER, da WEB e do AGENT: o PostgreSQL 18.6, o nginx, o PHP-FPM e o NATS do apt eram **reais**, o resto não. **Nada foi homologado em máquina ou VM Ubuntu nativa** (P-70, DEC-133), o SERVER real não foi exercitado por este fluxo, os pacotes não têm assinatura e não há repositório de pacotes. Cada seção marca o que é prova e o que é só orientação; o resumo está em [Provado e não provado](#provado-e-não-provado). Ubuntu 24.04: SERVER e AGENT por `.deb` funcionam, a **WEB por `.deb` não instala** (PHP 8.3, ela exige 8.4.1 ou mais): use a imagem OCI ([instalacao.md](instalacao.md#imagem-oci-compose)).

## Visão geral e caminhos

Um host só (o padrão) roda: PostgreSQL 18, NATS JetStream, `tarantula-server` (REST em loopback), a WEB (`tarantula-web` = pool PHP-FPM próprio + nginx) e um proxy TLS na frente. O AGENT costuma ficar **em outro host**, perto dos equipamentos.

| Caminho | Quando | Seção |
|---|---|---|
| **Guiado** | primeira instalação em host novo: um comando faz tudo que é seguro automatizar | [Instalação guiada](#instalação-guiada-tarantula-setup) |
| **Manual** | entender cada passo, ou o seu ambiente não permite o assistente | [Passo a passo manual](#passo-a-passo-manual) |

## Dimensionamento (sem promessa de capacidade)

Milhares de ativos fazem parte do requisito (DEC-015), mas **não existe capacidade medida válida**: a única medição disponível achou um gargalo ainda não corrigido ([seguranca-e-limites.md](seguranca-e-limites.md)). Por isso este guia **não** dá tabela de "ativos por servidor". O que existe:

- **Piso de laboratório do `setup`** (aviso, não dimensionamento): `tarantula setup` avisa abaixo de `2 GB` de memória, avisa abaixo de `10 GiB` livres em `/var/lib` e recusa abaixo de `2 GiB`.
- **Conexões**: cada requisição e cada sessão de AGENT usam uma conexão do pool do SERVER (`TARANTULA_DB_POOL_MAX`); o pool precisa caber no `max_connections` do PostgreSQL junto com as demais conexões ([escala.md](escala.md)).
- **Disco**: o PostgreSQL, os artefatos (`/var/lib/tarantula-server/artifacts`, cópia canônica, DEC-044), os backups (`backup create` copia banco **e** artefatos) e o spool do AGENT crescem com o uso. Monitore `tarantula health` e `df`, e dimensione **medindo a sua carga**: o `doctor` do SERVER avisa espaço baixo.
- **Um processo SERVER por banco**: não há alta disponibilidade do SERVER (estado do portão de manutenção e do relé do terminal em memória).

## Rede, portas e firewall

| Porta | Quem escuta | Exposição |
|---|---|---|
| `443/tcp` | nginx, site TLS (`tarantula-tls`, do `setup` ou o seu) | **a única que os usuários alcançam** |
| `80/tcp` | nginx (redireciona para https) | opcional |
| `8080` | `tarantula-server` (REST) | **só loopback**; o SERVER recusa outro endereço |
| `8081` | nginx do pacote `tarantula-web` (HTTP) | **só loopback**; o TLS é do proxy da frente |
| `5432` | PostgreSQL | só loopback (o padrão do Ubuntu); não abra |
| `4222` | NATS | só loopback (`nats://` sem TLS só vale em loopback) |
| `7443/tcp` | canal de AGENTs (gRPC/mTLS) | **só se ligado** (`TARANTULA_AGENT_BIND`); aberto para os hosts dos AGENTs |
| `7444/tcp` | inscrição de AGENT (modo gerenciado) | loopback por padrão |
| `22/tcp` | SSH | o seu |

Regras sugeridas para o `ufw` (o `setup` as **sugere** e só aplica com `--apply-ufw` e a palavra `ATIVAR`; **ativar o `ufw` sem liberar o SSH derruba a sua sessão**):

```bash
sudo ufw allow 22/tcp
sudo ufw allow 443/tcp
sudo ufw enable
```

Se o host também recebe AGENTs: `sudo ufw allow 7443/tcp`. O comando `tarantula doctor` mostra quem escuta onde e acusa PostgreSQL ou NATS em todas as interfaces. **Provado** (contêiner): `doctor` lê as portas por `ss`. **Não provado**: `ufw` ativado.

## Usuários, grupos e permissões

Criados pelos pacotes (usuários de sistema, sem shell de login e sem home; o `doctor` confere):

| Usuário | Criado por | Estado | Modo |
|---|---|---|---|
| `tarantula-server` | `tarantula-server` | `/var/lib/tarantula-server` (com `artifacts/` e `data/`) | 0750 |
| `tarantula-web` | `tarantula-web` | `/var/lib/tarantula-web` (SQLite local de sessões e cache, `storage`) | 0750 |
| `tarantula-agent` | `tarantula-agent` | `/var/lib/tarantula-agent` | **0700** (o AGENT recusa grupo e outros) |
| `tarantula-nats` | `tarantula setup` | `/var/lib/tarantula-nats` (JetStream) | 0750 |

Configuração e segredos (o `doctor` reprova modo mais aberto):

| Caminho | Dono e modo | Conteúdo |
|---|---|---|
| `/etc/tarantula-server` | `root:tarantula-server` 0750 | configuração do SERVER |
| `/etc/tarantula-server/server.env` | `root:root` 0644 | configuração **não secreta** (conffile) |
| `/etc/tarantula-server/secrets/*` | `root:tarantula-server` **0640** | chaves de 64 hexadecimais, URL do runtime, token do NATS |
| `/etc/tarantula-server/secrets/migration_database_url` | `root:root` **0600** | credencial do **dono do schema**: o serviço **não** a lê |
| `/etc/tarantula-server/secrets/recovery_database_url` | `root:root` **0600** | credencial do console de recuperação: o serviço não a lê |
| `/etc/tarantula-web/web.env` | `root:tarantula-web` 0640 | `APP_KEY` e configuração da WEB |
| `/etc/tarantula-nats/*` | `root:tarantula-nats` 0750 / arquivos 0640 | `nats.conf` e `auth.conf` (token) |

Segredos entram sempre por **arquivo** (`NOME_FILE=caminho`) e o `entrypoint.sh` do pacote os converte em variável **só no processo filho**; nunca em argumento de linha de comando ([operacao.md](operacao.md#variáveis-de-ambiente)).

## Relógio e NTP

O relógio errado quebra o TOTP, a validade de certificados e as autorizações com prazo; o SERVER e o AGENT **não** confiam em relógio sem fonte confiável (DEC-036). No Ubuntu o `systemd-timesyncd` já sincroniza por padrão; confira:

```bash
timedatectl status
timedatectl set-ntp true
```

Para mais precisão ou rede sem NTP público, instale `chrony` e confira com `chronyc tracking`. O `setup` e o `doctor` avisam se `NTPSynchronized` for `no`. O AGENT tem regras próprias (NTS, `[time]` do `agent.toml`): [runbooks.md](runbooks.md#relógio-não-confiável). **Provado** (contêiner): o aviso. **Não provado**: sincronização real (o contêiner usa o relógio do hospedeiro).

## Instalação guiada: `tarantula setup`

**Pré-requisitos**: Ubuntu 26.04 limpo, `root` (`sudo`), os `.deb` num diretório (veja [Obter os pacotes](#obter-os-pacotes)), a **lista de senhas bloqueadas ASSINADA** e a chave pública dela (do release: o pacote **não** traz a lista real, [instalacao.md](instalacao.md#pré-requisitos-comuns)), o nome DNS pelo qual os usuários entrarão e, se tiver, o certificado TLS.

1. Instale o pacote do SERVER, que traz o comando e o assistente (o `apt` resolve as dependências):

```bash
sudo apt-get install ./tarantula-server_*.deb
```

2. **Ensaie** (não altera nada): mostra cada etapa e o que faria.

```bash
sudo tarantula setup --dry-run --deb-dir /srv/debs --public-url https://tarantula.empresa.local --self-signed --blocklist-dir /srv/blocklist --blocklist-public-key HEX64
```

3. Execute (sem `--yes` ele pergunta antes de instalar do `apt` e de migrar). `--sha256sums` confere os `.deb` contra a lista de quem os forneceu; **sem essa lista a confirmação de cada `.deb` exige terminal, mesmo com `--yes`**, e o `.deb` é lido e instalado a partir de uma cópia do root:

```bash
sudo tarantula setup --deb-dir /srv/debs --sha256sums /srv/debs/SHA256SUMS --public-url https://tarantula.empresa.local --tls-cert /etc/ssl/tarantula.crt --tls-key /etc/ssl/tarantula.key --blocklist-dir /srv/blocklist --blocklist-public-key HEX64
```

4. **Crie o primeiro administrador**, num terminal (o assistente não o automatiza: o `bootstrap` mostra o segredo TOTP e o material de recuperação **uma vez**):

```bash
sudo tarantula bootstrap
```

5. Entre pela WEB, configure a **URL pública da instância** ([abaixo](#primeiro-administrador-e-url-pública)) e rode `sudo tarantula health`.

O que ele faz, na ordem (detalhes em [comando-tarantula.md](comando-tarantula.md#tarantula-setup)): confere pré-requisitos; instala `postgresql-18` e `nats-server` **do apt do Ubuntu**; instala os `.deb`; cria papéis e banco com **senhas aleatórias que só existem em arquivos 0600/0640**; configura o NATS em loopback com token; gera as chaves e a `APP_KEY` **sem imprimi-las**; edita `server.env` e `web.env` **sem sobrescrever o que já existe**; migra; monta o site TLS; **sugere** o firewall; habilita e inicia postgres → nats → server → web; roda `tarantula health`. É **idempotente**: repetir o comando mantém tudo que existe.

**Quando o Ubuntu não traz a versão exigida o assistente PARA** (`78`) e diz o que fazer, em vez de baixar algo: o `postgresql-18` (provado: 18.6) e o `nats-server` precisam estar no repositório; se não estiverem, o texto dá o caminho (PGDG para o PostgreSQL; para o NATS, baixar você mesmo o binário oficial, **conferir o SHA-256** contra o arquivo de somas publicado na mesma página e passar `--nats-bin`, e o `setup` mostra versão e hash e pede a sua confirmação). Observado em **18/11/2026** no espelho padrão do 26.04: `postgresql-18` `18.6`, `nats-server` `2.10.27` (universe), `php-fpm` `8.5`, `nginx` `1.28`; confira com `apt-cache policy`. **A única versão do NATS provada com o SERVER é a `2.15.1`**; a do Ubuntu é a `2.10.27` e o `setup` avisa que ela **não foi provada** (você decide usá-la ou trazer a `2.15.1`).

**Provado** (contêiner Ubuntu 26.04 + systemd, binários de mentira para SERVER/WEB/AGENT): `--dry-run` completo sem alterar nada; execução real (PostgreSQL 18.6 e NATS do apt, papéis, arquivos de credencial 0600/0640, chaves distintas 0640, `APP_KEY`, site TLS de laboratório, serviços na ordem, `health` verde) e uma **segunda execução sem mudar nenhum segredo**; a unidade `tarantula-nats` sob systemd real com JetStream; o login do runtime entra no banco sem `SUPERUSER` nem `BYPASSRLS`. **Não provado**: o `bootstrap` (interativo; o assistente o pula sem terminal ou com `--yes`), `migrate` com migrações reais, ufw, VM nativa, Ubuntu 24.04.

### Obter os pacotes

Os `.deb` são **sem assinatura e não destinados à distribuição** (DEC-133; ver [instalacao.md](instalacao.md#server-por-deb-ubuntu-2404-e-2604)). Saem de `python -X utf8 tools/package_oci.py build` seguido de `python -X utf8 tools/package_deb.py build` (exige Podman) em `.local/package/debs/<versão>/`. Quem os fornece deve publicar um `SHA256SUMS`; sem ele o `setup` só **mostra** o hash e pede a sua confirmação.

## Passo a passo manual

Para entender (ou quando o assistente não serve), a mesma instalação à mão. A ordem é obrigatória: **papéis e banco, segredos, `config check`, `migrate`, `bootstrap`, subir o serviço** ([instalacao.md](instalacao.md#primeira-subida)).

### PostgreSQL 18

```bash
sudo apt-get install postgresql-18
sudo systemctl enable --now postgresql
```

O SERVER **não cria** papéis nem banco. Crie-os uma vez com o SQL de [instalacao.md](instalacao.md#papéis-do-postgresql-feitos-uma-vez-por-um-administrador-do-banco), conectado como `postgres` (`sudo runuser -u postgres -- psql`), com senhas **aleatórias** que você guarda em arquivos 0600/0640 (nunca na linha de comando). Nenhum papel do Tarântula é `SUPERUSER`, `BYPASSRLS` nem `CREATEROLE`. Pontos do PostgreSQL do Ubuntu:

- `listen_addresses` padrão é loopback: **deixe**. O `pg_hba.conf` padrão aceita `scram-sha-256` em `127.0.0.1`, que é o que o SERVER usa; não acrescente `trust`.
- **Não registre parâmetros de SQL** (`log_statement` `all`/`mod`, `log_min_duration_statement`, `pgaudit` com parâmetros): um candidato de senha negado ainda é um parâmetro. O papel do console já vem com o registro desligado. O `setup` cria os papéis numa sessão com `log_statement` em `none` (senão um `CREATE ROLE ... PASSWORD` iria ao log do PostgreSQL) e avisa se o servidor estiver com `log_statement` ligado.
- Versões menores (segurança) reiniciam o PostgreSQL: o SERVER sai sozinho em cerca de 12 s e volta por `Restart=on-failure` ([runbooks.md](runbooks.md#postgresql-indisponível)); programe a janela.
- Backup e restauração usam `pg_dump`/`pg_restore` do mesmo major (veja [backup-restauracao.md](backup-restauracao.md)).

Confira: `sudo tarantula doctor` (verifica os papéis sem privilégio indevido) e `sudo tarantula postgres status`.

### NATS JetStream

Opcional para o SERVER subir (sem `TARANTULA_NATS_URL` a mensageria fica indisponível e `ready` mostra `messaging`). Com mensageria: `nats://` **só em loopback**, `tls://` para outro host; use **token** (`TARANTULA_NATS_TOKEN_FILE`) ou usuário/senha, nunca os dois. O `setup` cria `tarantula-nats.service` (usuário `tarantula-nats`, `nats.conf` em loopback, `auth.conf` com token 0640, JetStream em `/var/lib/tarantula-nats`, sandbox do systemd) e **mascara** a unidade `nats-server` da distribuição antes de instalar o pacote (o `apt` a iniciaria sem autenticação) e tenta desmascarar e desabilitar depois (numa execução completa de prova a unidade terminou **mascarada**, o que é seguro: ela não sobe sem autenticação; a causa não foi esclarecida e uma execução isolada a desmascarou). À mão, o modelo é `packaging/oci/compose/nats.conf`. A versão provada é a `2.15.1`; a do Ubuntu `2.10.27` não foi provada. A retomada depois de uma indisponibilidade **longa** do NATS não foi exercitada ([runbooks.md](runbooks.md#nats-indisponível)).

### SERVER, WEB e AGENT por `.deb`

Instale pelo `apt` (resolve as dependências; o pacote da WEB traz nginx e PHP 8.4.1 ou mais, que o 26.04 tem):

```bash
sudo apt-get install ./tarantula-server_*.deb ./tarantula-web_*.deb
```

Os pacotes **não** habilitam nem iniciam nada, **não** migram e **não** criam segredo nem banco. Depois: crie os segredos (`head -c 32 /dev/urandom | od -An -tx1 | tr -d ' \n'` para cada chave de 64 hexadecimais, **todas diferentes**) em `/etc/tarantula-server/secrets` com `root:tarantula-server` 0640; preencha `server.env` e `web.env`; coloque a **lista de senhas assinada** em `/var/lib/tarantula-server/data/blocklist` (dono `tarantula-server`); rode `sudo tarantula config check`; faça o `migrate` com a credencial do dono **em arquivo** ([instalacao.md](instalacao.md#server-por-deb-ubuntu-2404-e-2604)); `sudo tarantula bootstrap`; e só então:

```bash
sudo tarantula enable all
sudo tarantula start all
sudo tarantula health
```

O AGENT (outro host): `sudo apt-get install ./tarantula-agent_*.deb`, depois o procedimento de [instalacao.md](instalacao.md#agent-por-deb-ubuntu-2404-e-2604) (segredo mestre cifrado pelo systemd, `agent.toml`, `init`, `enroll`) e `sudo tarantula-agentctl start`.

## Proxy TLS

A WEB fala **HTTP só em `127.0.0.1:8081`** e exige `APP_URL` com `https://` (DEC-104); o TLS é do proxy da frente. Duas opções:

- **O seu proxy** (recomendado em produção): siga [instalacao.md](instalacao.md#proxy-tls-da-web): `TRUSTED_PROXIES` com o IP do proxy (sem isso o limite de login vira global e **não há HSTS**), o proxy **sobrescreve** `X-Forwarded-*`, **não** registra a query string no log, repassa `Upgrade`/`Connection` de `/api/v1/terminal/ws`, **não** reescreve o `Origin` e aceita corpo de pedido de pelo menos `client_max_body_size 3m;` (o padrão do nginx recusa a importação de CSV com 413).
- **O site do `setup`** (`tarantula-tls`): escuta `80` (redireciona) e `443`, proxy para `127.0.0.1:8081`, `TLSv1.2` e `TLSv1.3`, tickets de sessão desligados, sobrescreve `X-Forwarded-For`/`-Proto`/`-Port`, log de acesso **sem query string**, `client_max_body_size 3m;`, bloco do WebSocket com leitura de `700 s`, e define `TRUSTED_PROXIES=127.0.0.1`. Certificado: `--tls-cert`/`--tls-key` do operador (validade, correspondência da chave e modo da chave conferidos) **ou** `--self-signed`, de **laboratório**: válido `90` dias, com `LABORATORIO` no nome e no arquivo, e o `doctor` avisa enquanto ele for o ativo. **Não** o use em produção.

**Let's Encrypt** (só documentado, **não** automatizado nem provado): em um host com nome público e portas `80`/`443` acessíveis, instale `certbot` e `python3-certbot-nginx` pelo `apt`, emita para o seu nome e aponte `--tls-cert`/`--tls-key` do `setup` para `/etc/letsencrypt/live/<nome>/fullchain.pem` e `privkey.pem` (`sudo tarantula setup --only tls ...`); a renovação é do `certbot` (timer do systemd) e exige recarregar o nginx. O `setup` **não** fala com a autoridade de certificados.

## Primeiro administrador e URL pública

`sudo tarantula bootstrap` cria o **primeiro Administrador global** (login único e estável, e-mail opcional, senha pela política e pela lista assinada, segredo TOTP mostrado uma vez, **material de recuperação** `TARREC-...` mostrado uma vez e redigitado). Custódia do material: guarde-o **fora do servidor** e gire-o depois de restaurar backup ou trocar o custodiante ([instalacao.md](instalacao.md#primeiro-administrador-global-bootstrap)). Depois do `bootstrap` e do login, configure a **URL pública da instância** (a mesma que o navegador mostra), senão o terminal remoto responde `403 origin_not_allowed`:

```bash
tarantula login
tarantula instance get
tarantula instance set --if-match REVISAO --set public_url=https://tarantula.empresa.local
```

(`REVISAO` vem de `instance get`; a mudança vale em até 30 s.) **Não provado** aqui: o `bootstrap` e a API (os binários da prova eram de mentira).

## Inscrição de AGENT

Cada AGENT se inscreve **uma vez**, com um grant de uso único emitido por um administrador; o token nunca vai em argumento. O fluxo completo, a PKI (`external` ou `managed`) e os códigos de saída do `enroll` estão em [instalacao.md](instalacao.md#inscrição-de-agent). No host do AGENT, o `tarantula-agentctl` opera o serviço:

```bash
sudo tarantula-agentctl status
sudo tarantula-agentctl start
sudo tarantula-agentctl logs -n 50
```

Para o SERVER aceitar AGENTs: `TARANTULA_AGENT_BIND`, certificado e chave do canal e a CA (ou a PKI gerenciada), mais `artifact_key` e `pki_key` (`tarantula setup --agent-channel` gera as chaves; o resto é configuração sua); abra `7443/tcp` só para os hosts dos AGENTs.

## Operação diária

```bash
sudo tarantula status
sudo tarantula web restart
sudo tarantula server logs -n 100
sudo tarantula doctor
```

Referência completa, com códigos de saída: [comando-tarantula.md](comando-tarantula.md). Regras que valem sempre: `tarantula web ...` **nunca** mexe no `php-fpm` do Ubuntu; `all` nunca para nem reinicia o PostgreSQL (só `tarantula postgres stop|restart`, com terminal ou `--confirm-postgres`; `--yes` não basta); `start` espera ficar pronto; `config show` nunca mostra segredo. Monitoramento: `tarantula health --json` e `tarantula status --json` dão `schema` e `exit` para um verificador externo; `/metrics` ([operacao.md](operacao.md#saúde-e-metrics)) é opcional.

## Backup e restauração

Resumo; o procedimento é de [backup-restauracao.md](backup-restauracao.md). `tarantula-server backup create` roda **no host do SERVER**, com credencial privilegiada do banco e `pg_dump`; **o pacote sem as chaves não restaura nada útil**: guarde `secrets/` (`totp_key`, `credential_key`, `artifact_key`, `package_signing_key`, `recording_key`, `pki_key`) **fora do host**, mais o material de recuperação, e a `APP_KEY` se quiser manter as sessões. Para um backup **sem ingestão nova**, siga o roteiro de [Upgrade](#upgrade): manutenção, **parar o SERVER**, só então copiar. Restaure **sempre** primeiro num ambiente isolado (a ferramenta recusa banco ou diretório não vazios). O ensaio de restauração com os seus dados é a prova que importa.

## Upgrade

```bash
sudo tarantula upgrade-check
```

Siga o roteiro de [operacao.md](operacao.md#upgrade): `migrate plan` com o binário novo → manutenção (`tarantula maintenance on`) → **parar o SERVER** (`tarantula server stop`) → **backup** → `migrate` → `tarantula server start` → `tarantula health` → desligar a manutenção. O pacote do SERVER **para o serviço e não o reinicia** (um binário novo contra o banco antigo falha); o do AGENT é **religado** se estava ativo; o da WEB reinicia **só o pool próprio**. Migração é imutável e não há "voltar": o caminho de volta é restaurar o backup. Para controlar a janela, **retenha** os pacotes: `sudo apt-mark hold tarantula-server tarantula-web tarantula-agent` e libere (`apt-mark unhold`) quando for atualizar; os `.deb` locais não vêm de um repositório, então o `unattended-upgrades` não os atualiza, mas as atualizações de segurança do PostgreSQL e do nginx chegam por ele. **Não executado de ponta a ponta** ([operacao.md](operacao.md#upgrade)).

## Desinstalação e `purge`

`apt-get remove` mantém configuração, segredos, dados e usuário. O `purge` só apaga estado, segredos e usuário com `TARANTULA_PURGE_DATA=yes` e é **IRREVERSÍVEL** (as chaves não se recuperam; o spool do AGENT guarda resultados ainda não sincronizados). Antes: backup e chaves fora do host.

`stop all` não inclui o PostgreSQL (ele pode atender outros sistemas); pare-o pelo nome só se for o caso (`tarantula postgres stop`, com terminal ou `--confirm-postgres`).

```bash
sudo tarantula stop all --yes
sudo apt-get remove tarantula-web tarantula-agent tarantula-server
sudo TARANTULA_PURGE_DATA=yes dpkg --purge tarantula-web tarantula-agent tarantula-server
```

O que o `tarantula setup` criou **fora** dos pacotes e o `purge` não remove (faça à mão, se quiser): `tarantula-nats.service` (`/etc/systemd/system`), `/etc/tarantula-nats`, `/var/lib/tarantula-nats`, o usuário `tarantula-nats`, os sites `tarantula-tls` e `tarantula-web` em `/etc/nginx/sites-enabled` (e `sites-available`), `/etc/tarantula-web/tls`, `/var/lib/tarantula-setup`, `/var/log/tarantula` e, no PostgreSQL, o **banco e os papéis** `tarantula_*` (`DROP DATABASE` é irreversível: só depois de confirmar o backup). **Provado**: o ciclo `remove`/`purge` dos pacotes (07-T2). **Não provado**: a limpeza manual acima.

## Hardening

Orientação (não há prova de homologação; confira com `tarantula doctor`):

- **Acesso**: SSH só por chave, sem login de root; `sudo` por grupo; o SERVER e a WEB nunca escutam fora do loopback.
- **Sandbox do systemd**: as unidades do SERVER e da WEB já vêm restritas (`NoNewPrivileges`, `ProtectSystem=strict`, `PrivateTmp`, sem capacidades, filtro de chamadas de sistema no SERVER); confira com `systemd-analyze security tarantula-server`. A unidade do NATS do `setup` aplica um subconjunto (sem filtro de chamadas nem `MemoryDenyWriteExecute`: sem prova).
- **Segredos**: modos 0640/0600 conferidos pelo `doctor`; chaves em cofre **fora** do host; a credencial do dono do schema e a do console nunca legíveis pelo serviço.
- **Rede**: `ufw` (ou o firewall da nuvem) só com `22` e `443` (e `7443` para AGENTs); PostgreSQL e NATS em loopback.
- **TLS**: o proxy do operador com certificado de autoridade confiável; HSTS só existe com `TRUSTED_PROXIES` certo.
- **Banco**: `scram-sha-256`, sem `trust`, sem registro de parâmetros, papéis sem privilégio de bypass (o SERVER recusa login privilegiado como runtime).
- **Atualizações**: aplique as de segurança do sistema em janela, sabendo que reiniciar o PostgreSQL derruba o SERVER por alguns segundos.
- **Backups**: cifrados em repouso pelo sistema de arquivos; o pacote não é cifrado de novo.

## Logs, journal e rotação

O SERVER e o AGENT escrevem **só no journal** (`tarantula logs ...`, redigido). Para reter além do padrão, crie um *drop-in* do `journald` com o **seu** limite (valores seus, o produto não fixa nenhum):

```bash
sudo nano /etc/systemd/journald.conf.d/tarantula.conf
sudo systemctl restart systemd-journald
```

```ini
[Journal]
Storage=persistent
SystemMaxUse=<limite de espaço>
MaxRetentionSec=<tempo de retenção>
```

Logs em arquivo: os do **nginx** (`/var/log/nginx/tarantula-web.access.log` e `tarantula-tls.access.log`, sem query string) são rotacionados pelo `logrotate` que o pacote `nginx` do Ubuntu instala (o padrão cobre `*.log` da pasta); o da **WEB** (`storage/logs` em `/var/lib/tarantula-web`, canal `single`, nível `warning`) **não tem rotação** automática: configure o seu `logrotate` com `copytruncate` ou apague por rotina. **Não provado**: a rotação (nem o *drop-in* do `journald` nem o `logrotate` foram executados).

## Troubleshooting por sintoma

| Sintoma | Primeiro passo | Causa provável e ação |
|---|---|---|
| `tarantula status` mostra `server` em `failed` | `sudo tarantula server logs -n 50` | `config check` reprovou (segredo ausente ou ilegível, lista de senhas ou chave pública inválida), banco fora, porta ocupada; corrija e `sudo tarantula server start` (ele limpa o limite de reinícios). [runbooks.md](runbooks.md#server-indisponível) |
| `web` ativo, mas `/up` responde `500` | `sudo tarantula doctor` | `APP_KEY` vazia ou `APP_URL` sem `https://` (falha fechada, DEC-104); `sudo tarantula setup --only secrets,config` |
| Navegador não abre a WEB | `sudo tarantula status web` e `nginx -t` | nginx parado (`tarantula web start` o inicia), site não habilitado, certificado vencido ou de laboratório, `443` fechado no firewall |
| WEB abre, login sem limite por IP e sem HSTS | `tarantula doctor` | `TRUSTED_PROXIES` vazio ([instalacao.md](instalacao.md#proxy-tls-da-web)) |
| Terminal remoto: `403 origin_not_allowed` | `tarantula instance get` | URL pública da **instância** ausente ou diferente da barra de endereço; o proxy reescreveu o `Origin` ([runbooks.md](runbooks.md#terminal-remoto-recusado-ou-sem-abrir)) |
| `tarantula health` dá aviso de manutenção | `tarantula maintenance status` | modo manutenção ligado (upgrade em curso?); `tarantula maintenance off` ou `sudo tarantula maintenance off --console` |
| SERVER cai quando o PostgreSQL reinicia | `tarantula postgres status` | esperado (falha fechada); volta por `Restart=on-failure`; depois de 5 falhas em 5 minutos fica `failed` |
| `setup` parou com `78` | leia a mensagem | falta `postgresql-18`/`nats-server` no repositório, porta ocupada, `--deb-dir` sem o pacote; o texto diz o que fazer |
| `setup` não gravou valor | `--overwrite-config` | valor existente diferente é mantido sem a bandeira (de propósito) |
| `bootstrap` diz "já foi concluído" | entre com a conta | isso **não** confirma o material exibido; se não entrar, use a recuperação ([runbooks.md](runbooks.md#recuperação-de-conta)) |
| AGENT: `sync_unavailable` | `sudo tarantula-agentctl status` e `logs` | rede/TLS/SERVER; o AGENT continua coletando offline ([runbooks.md](runbooks.md#falha-de-sincronização-do-agent)) |
| Disco enchendo | `df -h` e `tarantula health` | backups acumulados, journal, artefatos; **nunca** apague o spool do AGENT |

## Provado e não provado

**Provado** (contêiner Ubuntu 26.04, systemd 259 como PID 1, Podman sobre WSL, em 18/11/2026; **binários de mentira** para SERVER, WEB e AGENT; PostgreSQL 18.6, nginx 1.28, PHP-FPM 8.5 e NATS do apt **reais**): o `.deb` do SERVER com o comando e o assistente; `tarantula setup` em `--dry-run`, real e repetido (idempotente); papéis e banco do PostgreSQL com as credenciais geradas, login do runtime sem privilégio de bypass; `tarantula-nats` real; site nginx TLS de laboratório; `tarantula status|start|stop|restart|reload|logs|health|doctor|config|upgrade-check|maintenance --dry-run`; a ordem de subida e de parada; o pool `tarantula-web` próprio com `/up` 200 sem tocar no `php-fpm` do sistema; `tarantula-agentctl`. Suíte de asserções e mutações em `packaging/ops/tests`; `shellcheck` limpo.

**Não provado**: máquina ou VM Ubuntu **nativa**; o SERVER, a WEB e o AGENT **reais** neste fluxo (`migrate` real, `bootstrap`, API, WEB de verdade); `maintenance on|off` contra o SERVER real; GPG/assinatura de pacote e repositório APT; Let's Encrypt; `ufw` ativado; NTP real; rotação de logs; a limpeza pós-`purge`; **NATS 2.15.1** neste fluxo (a prova usou a `2.10.27` do Ubuntu); Ubuntu 24.04 com o `setup` (só a detecção do sistema foi simulada); desempenho e capacidade (DEC-015).
