# Comando `tarantula` (operação do host) e `tarantula setup`

Parte de [docs/operacao](README.md). Referência do **comando de operação** do host do Tarântula: estado e ciclo de vida dos serviços, saúde, diagnóstico, configuração, pré-checagem de atualização, modo manutenção e a instalação guiada (`tarantula setup`). O guia ponta a ponta para um servidor Ubuntu é [ubuntu-26-04-servidor.md](ubuntu-26-04-servidor.md); aqui está só a referência. Fonte: `packaging/ops/` (os scripts, que são a verdade; `--help` de cada comando mostra o mesmo texto).

**O que foi provado e o que não:** veja [Provado e não provado](#provado-e-não-provado) no fim. Em uma frase: provado em **contêiner Ubuntu 26.04 com systemd real** (Podman), com **binários de mentira** no lugar do SERVER, do AGENT e da WEB; nada foi provado em máquina nativa nem contra o SERVER real.

## Onde fica e o que é (leia: há dois comandos chamados `tarantula`)

| Caminho | O que é | Pacote |
|---|---|---|
| `/usr/sbin/tarantula` | **comando de operação do host** (este documento) | `tarantula-server` |
| `/usr/bin/tarantula` | **cliente da API** (CLI/TUI: `login`, `organizations`, `instance`, `maintenance get\|set`...), documentado em [api.md](api.md) | `tarantula-server` |
| `/usr/sbin/tarantula-setup` | o assistente de instalação (o mesmo que `tarantula setup`) | `tarantula-server` |
| `/usr/sbin/tarantula-agentctl` | operação mínima do AGENT em um host **sem** o SERVER | `tarantula-agent` |

Os dois `tarantula` convivem por **caminho** (`/usr/sbin` e `/usr/bin` são arquivos diferentes: o `dpkg` não os confunde). No Ubuntu, **todo** `PATH` (o de login em `/etc/environment`, o de `su -l` e o `secure_path` do `sudo`) lista `/usr/sbin` **antes** de `/usr/bin` [conferido no contêiner Ubuntu 26.04 em 18/11/2026], então, **no host com o pacote `tarantula-server`, `tarantula` é o comando de operação para qualquer usuário**; o cliente da API fica "atrás" dele. Como o comando de operação **repassa ao cliente tudo o que não conhece**, quase nada muda para quem já usava o cliente:

- `tarantula ...` (ou `sudo tarantula ...`, ou `/usr/sbin/tarantula ...`): comando de operação; o que ele não reconhece vai ao cliente (`tarantula login`, `tarantula organizations list`, `tarantula instance get`...), então a documentação do cliente continua valendo.
- Três nomes existem nos dois (`status`, `doctor`, `version`) e, nesses, **o comando de operação ganha**; o do cliente é `tarantula cli status`, `tarantula cli doctor` e `tarantula cli version` (ou `/usr/bin/tarantula status` etc.). `maintenance get` e `maintenance set` também vão ao cliente.
- `/usr/bin/tarantula ...` ou `tarantula cli ...`: sempre o cliente da API.
- Fora do host do SERVER (uma estação com só o cliente) `tarantula status` e `tarantula doctor` continuam sendo os do cliente.
- O comando de operação sem root faz só leituras (`status`, `health`, `doctor` parcial, `logs` se o usuário lê o journal); o que muda estado pede root (`77`).

**Decidido:** o comando de operação fica em `/usr/sbin/tarantula` (o dono pediu `tarantula web status|start|stop`); o cliente da API é sempre alcançável por `tarantula cli ...` ou `/usr/bin/tarantula`.

## Códigos de saída

| Código | Significado |
|---|---|
| `0` | ok |
| `1` | **aviso**: funciona, mas degradado (modo manutenção ligado, NATS desligado por configuração, certificado de laboratório...) |
| `2` | **falha**: componente parado ou sem resposta, checagem reprovada, ação não concluída |
| `64` | uso incorreto (comando, componente ou opção desconhecidos; valor inválido; pergunta sem terminal e sem `--yes`) |
| `69` | ferramenta necessária ausente (`systemctl`, cliente da API...) |
| `77` | precisa de root |
| `78` | pré-requisito ou configuração não atendidos (no `setup`: o texto diz o que fazer) |
| `130` | cancelado pelo operador |

Os verbos repassados ao cliente da API devolvem os códigos **dele** ([api.md](api.md)); `maintenance on|off` e `bootstrap` também (são o cliente e o SERVER). `tarantula-server doctor` usa `0`, `3` (aviso) e `4` (falha); o comando de operação os converte em `0`, `1` e `2`.

## Opções comuns e componentes

Componentes: `postgres`, `nats`, `server`, `web`, `agent` ou `all`. `tarantula web status` e `tarantula status web` são o mesmo comando (vale para `status`, `start`, `stop`, `restart`, `reload`, `enable`, `disable` e `logs`).

| Opção | Onde | Efeito |
|---|---|---|
| `--dry-run` | tudo que muda estado | só mostra o que faria (`[dry-run] systemctl ...`); não exige root |
| `--yes` | `start`, `stop`, `restart`, `setup` | não pergunta. Não toca em segredo nem configuração existente, não ativa o firewall e **não basta** para parar/reiniciar o PostgreSQL nem para instalar um `.deb` ou binário sem hash conferido (confirmações próprias) |
| `--confirm-postgres` | `stop`, `restart`, `disable` do `postgres` | a confirmação própria para sem terminal (por exemplo em automação), no lugar da pergunta |
| `--timeout S` | `start`, `restart` | espera máxima até ficar pronto (padrão 60) |
| `--no-wait` | `start`, `restart` | não espera ficar pronto |
| `--json` | `status`, `health`, `doctor`, `config check`, `upgrade-check` | saída JSON (`schema` e `exit`) |
| `-n N`, `-f`, `--since X`, `--access` | `logs` | linhas (1 a 100000), acompanhar, desde um instante, log de acesso do nginx |

Segredo **nunca** vai em argumento, em log nem em eco: o comando recusa opções que pareçam senha, código ou segredo (`64`), pede a prova da pessoa pelo terminal e lê credenciais só por arquivo.

## Ordem e regras do ciclo de vida

- **Subida** (`start all`, `reload all`, `enable all`): postgres → nats → server → web (e o agent, se instalado **e habilitado**). **Parada** (`stop all`): a ordem inversa **sem o postgres** (agent se ativo, web, server, nats). `restart all` e `disable all` também deixam o postgres de fora.
- Depois de `start`/`restart` o comando **espera ficar pronto**: SERVER por `GET /healthz/ready` em loopback, WEB por `/up`, NATS e PostgreSQL pela porta. Se a unidade falhar, mostra a última falha do journal; se estourar o prazo, sai `2`.
- **`all` nunca para, reinicia nem desabilita o PostgreSQL** (ele pode atender outros sistemas do host): `stop all`, `restart all` e `disable all` o deixam de fora e dizem isso. Só pelo nome (`tarantula postgres stop|restart|disable`), e a confirmação exige **terminal** ou `--confirm-postgres`; `--yes` **não basta** (sem terminal e sem a bandeira sai `64`). Reiniciá-lo derruba o SERVER, que sai sozinho e volta por `Restart=on-failure` ([runbooks.md](runbooks.md#postgresql-indisponível)).
- **O `php-fpm` do Ubuntu nunca é tocado.** A WEB é a unidade própria `tarantula-web` (pool PHP-FPM do pacote). `web start` e `web restart` iniciam o nginx **só se estiver parado** e nunca o reiniciam nem o param (ele é do sistema e pode servir outros sites); `web reload` recarrega o pool e, depois de `nginx -t`, o nginx.
- Uma unidade em `failed` pelo limite de reinícios do systemd (`StartLimitBurst`) é limpa (`systemctl reset-failed`) antes de um `start`/`restart` explícito.
- O AGENT em `all` só entra se estiver habilitado (subir) ou ativo (parar): ele costuma ficar em outro host.

## `status`

```bash
tarantula status
tarantula status server --json
tarantula web status
```

Por componente: serviço (ativo/habilitado), versão, prontidão, instante de início e a **última falha do journal** (redigida). Para o SERVER acrescenta **migrações pendentes**: só leitura (`tarantula-server migrate status`, **nunca aplica**), exige root e o arquivo da credencial do dono; sem isso diz "não verificado". Mostra o espaço livre de `/var/lib`. Componente não instalado aparece como tal e só vira falha se foi pedido por nome. Saída: `0` tudo ativo e pronto, `1` algum aviso, `2` parado/falho.

## `health` e `doctor`

`tarantula health` é a checagem **rápida** (serviço ativo e pronto de cada componente instalado e espaço livre). `tarantula doctor` é o diagnóstico **acionável**: cada aviso ou falha diz o comando para corrigir. Ambos só leem, aceitam `--json` e usam `0`/`1`/`2`.

O `doctor` confere: sistema operacional (26.04 é o padrão; 24.04 avisa que a WEB `.deb` não instala; outro é "fora da matriz"), arquitetura, systemd, pacotes, usuários sem shell de login, **permissões** (`/etc/tarantula-server` 0750 `root:tarantula-server`, `secrets/` e cada segredo 0640, as credenciais do dono e do console 0600 `root:root` para o serviço **não** as ler, `/var/lib/tarantula-agent` 0700, `web.env` 0640), lista de senhas assinada configurada, `APP_KEY`, `APP_URL` com https, `TRUSTED_PROXIES`, **portas** (REST em loopback; PostgreSQL e NATS não devem escutar em todas as interfaces), **papéis do PostgreSQL** sem `SUPERUSER`, `BYPASSRLS` nem `CREATEROLE` (consulta direta, como `postgres`, além da que o SERVER faz), relógio/NTP, espaço, versão do PHP (8.4.1 ou mais), `nginx -t`, validade e natureza do certificado do proxy do `setup` (acusa o de **laboratório**), firewall (só informa), unidades `failed`, e **invoca** `tarantula-server doctor` e `tarantula-agent check` (não os reimplementa; a saída do SERVER vai ao fim). Não confere a URL pública da **instância**: ela está no banco ([instalacao.md](instalacao.md#url-pública-da-instância-terminal-remoto)).

## `logs`

```bash
tarantula server logs -n 50
tarantula logs web --since '1 hour ago'
tarantula web logs --access -n 20
```

`journalctl` das unidades, **redigindo** o que parece segredo: URL com senha, `Bearer`, `TARENR_`/`TARREC-`, `base64:` longo, valores de `password`/`secret`/`token`/`APP_KEY` e qualquer sequência de 64 hexadecimais. É melhor esforço: a fonte não deveria registrar segredo. `--since` aceita só letras, dígitos, espaço e `:.+-`. O journal exige root ou os grupos `adm`/`systemd-journal`.

## `config show` e `config check`

`tarantula config show [server|web|agent|nats]` imprime `server.env`, `web.env` e `agent.toml` **sem segredos**: chaves, senhas, tokens e URLs de banco aparecem como `****`, a `APP_KEY` como `(definida)` ou `(VAZIA)`; os arquivos em `secrets/` **nunca são lidos**.

`tarantula config check` valida sem imprimir valores: nome desconhecido (contra `variaveis.json`, instalada em `/usr/share/tarantula-server`; erro de digitação seria ignorado em silêncio pelo SERVER), **segredo inline** (deve ser `NOME_FILE`), `NOME` e `NOME_FILE` juntos (o entrypoint recusa), arquivo ausente, vazio ou legível por todos, bind fora do loopback, `nats://` fora do loopback, as variáveis obrigatórias, chaves de 64 hexadecimais **distintas** entre si, `APP_KEY` e `APP_URL`; e chama `tarantula-server config check` com o ambiente do serviço. Veja [operacao.md](operacao.md#validar-a-configuração-config-check-e-doctor) para o que o SERVER avalia.

## `upgrade-check`

Pré-checagem **antes** de `apt upgrade` (só leitura): pacotes instalados e candidatos, `dpkg --audit`, pacotes retidos, espaço livre, unidades `failed`, e o roteiro obrigatório (`migrate plan` com o binário novo → manutenção → **parar o SERVER** → **backup** → `migrate` → subir → desligar a manutenção), com os lembretes de que o pacote **para** o SERVER e não o reinicia, de que o AGENT é religado e de que migração aplicada é imutável ([operacao.md](operacao.md#upgrade)). Bloqueio (`2`): `dpkg` quebrado, pouco espaço ou unidade `tarantula-*` falha.

## `maintenance` e `bootstrap`

```bash
tarantula maintenance status
tarantula maintenance on
tarantula maintenance off --dry-run
sudo tarantula maintenance off --console
```

`maintenance status|on|off` encapsulam o cliente da API (`tarantula maintenance get|set`, 07-T18 / DEC-138): ligar e desligar exigem ser **Administrador global já autenticado** (`tarantula login`) e a **prova da pessoa** (código TOTP novo ou senha atual), pedida pelo próprio cliente em prompt mascarado num terminal. O comando lê a revisão atual (`ETag`) e envia `--if-match` e a confirmação `LIGAR`/`DESLIGAR`; **nunca** aceita nem lê senha ou código (um argumento com cara de segredo sai `64`). `off --console` é a saída de emergência no host do SERVER (`tarantula-server maintenance off`, com a credencial do dono do schema, root, só desliga). `--dry-run` mostra o `set` exato sem executar. **Não provado contra o SERVER real** (o cliente da API da prova era um substituto): a extração da revisão do JSON do cliente foi testada contra um JSON de mentira com o formato do `etag` do contrato.

`tarantula bootstrap` roda `tarantula-server bootstrap` como o usuário do serviço, com o ambiente do serviço (precisa de root). É **interativo** e exige terminal na entrada e na saída; sem terminal sai `78` sem tocar em nada.

## `version`

`tarantula version`: versões dos pacotes `tarantula-*` e de PostgreSQL, NATS, PHP, nginx e do sistema. Os artefatos saem **sem assinatura** (DEC-133).

## `tarantula setup`

Instalação guiada e **idempotente**: cada etapa confere o estado real antes de agir e repetir o comando não duplica nem sobrescreve. Detalhes de uso no guia [ubuntu-26-04-servidor.md](ubuntu-26-04-servidor.md#instalação-guiada-tarantula-setup).

```bash
sudo tarantula setup --list-steps
sudo tarantula setup --dry-run --deb-dir /srv/debs --public-url https://tarantula.empresa.local --self-signed
sudo tarantula setup --only secrets
sudo tarantula setup --resume --yes --deb-dir /srv/debs
```

| Etapa | O que faz |
|---|---|
| `preflight` | root, SO, arquitetura x86_64, memória, disco, relógio, portas livres (8080, 8081, 5432, 4222, 443: ocupada por outro programa = para) |
| `packages` | `postgresql-18` e `nats-server` pelo `apt` **do Ubuntu** (origem e versão mostradas e confirmadas); se o repositório não traz `postgresql-18` ou `nats-server`, **para (`78`) e diz o que fazer**; nunca baixa nem adiciona repositório |
| `debs` | instala `tarantula-server`, `tarantula-web` (e `tarantula-agent` com `--with-agent`) de `--deb-dir`: cada `.deb` é **copiado** para um diretório do root e lido, conferido e instalado **a partir da cópia**; SHA-256 mostrado e **conferido** contra `--sha256sums` (hash que não consta = nada é instalado); **sem `--sha256sums` a confirmação exige TERMINAL, mesmo com `--yes`** (sem terminal sai `78`) |
| `postgres` | cria `tarantula_runtime`, `tarantula_recovery`, `tarantula_owner`, `tarantula_app`, `tarantula_console` e o banco, **sem** `SUPERUSER`/`BYPASSRLS`/`CREATEROLE`; senhas aleatórias só em `secrets/database_url` (0640), `migration_database_url` e `recovery_database_url` (0600 `root:root`); a sessão SQL desliga o registro de instruções (`log_statement`, `log_min_duration_statement`, `log_min_duration_sample`, `log_transaction_sample_rate`) e **avisa** se o servidor os tem ligados; cada credencial nova é gravada como `.new` **antes** do SQL e só renomeada depois dele (falha do SQL = nada alterado); arquivo existente de formato desconhecido, ilegível ou de papel sem a bandeira **nunca** é apagado ou trocado sem `--reset-db-passwords`. A senha **não** vai como hash SCRAM (vai em claro na sessão SQL, por stdin) |
| `nats` | `tarantula-nats.service` em loopback com token (arquivos 0640); o `nats-server` da distribuição (a unidade `nats-server` do `apt` é **mascarada antes** da instalação para não subir sem autenticação), ou o seu (`--nats-bin`: copiado para um diretório do root, SHA-256 mostrado, confirmação em **terminal**; só **depois** dela o binário roda, uma vez, como `nobody`, para ler a versão; **nada** disso em `--dry-run`) |
| `secrets` | chaves de 64 hexadecimais distintas (`totp_key`, `credential_key`, `package_signing_key`, `recording_key`; com `--agent-channel` também `artifact_key` e `pki_key`) e `APP_KEY`, **só se não existirem**; nunca impressas |
| `config` | `server.env` e `web.env`; valor existente diferente **não** é trocado sem `--overwrite-config`; copia a lista de senhas assinada (`--blocklist-dir`) e a chave pública (`--blocklist-public-key`) |
| `migrate` | `migrate status` e, se pendente e confirmado, `migrate` com a credencial do dono em arquivo, com o SERVER parado |
| `tls` | site nginx `tarantula-tls` com o certificado informado (`--tls-cert`/`--tls-key`) ou **autoassinado de laboratório** (`--self-signed`, 90 dias, nome `LABORATORIO`); `nginx -t` antes de recarregar, com desfazer dos links se reprovar. Let's Encrypt: só documentado |
| `firewall` | **sugere** regras `ufw` (a porta do SSH vem de `sshd -T`, do `ssh.socket` ou do que escuta); com `--apply-ufw` ele **acrescenta** as regras `allow` (que **ficam gravadas** mesmo que você não ative) e só **ativa** o `ufw` se você digitar `ATIVAR` num terminal |
| `bootstrap` | o primeiro Administrador global: **interativo, exige terminal**; com `--yes` ou sem terminal é pulado com a instrução |
| `services` | habilita e inicia na ordem postgres → nats → server → web (SERVER e WEB só com a lista de senhas configurada) |
| `health` | `tarantula health` |

Opções além das de `--help`: `--only ETAPA[,ETAPA]`, `--skip ETAPA[,ETAPA]`, `--resume` (pula as concluídas), `--db-name`, `--reset-db-passwords` (gera **nova** senha de um papel que existe sem arquivo de senha; invalida quem usa a antiga; confirmação própria), `--force-os`. O log (`/var/log/tarantula/setup.log`, 0600) leva comandos e decisões, **nunca** segredos. O estado de `--resume` fica em `/var/lib/tarantula-setup`.

**Etapas parciais.** Uma etapa que não pôde terminar (papel do banco sem arquivo de senha, lista de senhas assinada ausente, `bootstrap` não executado) devolve um código "pendente": o `setup` segue, **não** a marca como concluída (o `--resume` a refaz), lista as pendências no fim e sai `1`. `migrate` só aplica migrações com o código `3` de `migrate status` (pendentes); qualquer outro código **para** e mostra o status. `--public-url` (`https://host[:porta][/caminho]`) e `--db-name` (`[a-z_][a-z0-9_]*`) são validados.

**Confirmações.** `--yes` aceita as perguntas comuns (instalar do `apt` com `--no-remove`, instalar um `.deb` cujo hash você conferiu por `--sha256sums`, migrar). Tudo que é **destrutivo** exige uma bandeira própria *e* confirmação (ou as duas bandeiras com `--yes`): `--overwrite-config`, `--reset-db-passwords`, `--apply-ufw`. Sem a bandeira, `--yes` apenas mantém o que existe e avisa.

## `tarantula-agentctl` (host só com o AGENT)

```bash
sudo tarantula-agentctl status
sudo tarantula-agentctl start
tarantula-agentctl logs -n 20
tarantula-agentctl check
```

`status [--json]`, `start`, `stop`, `restart`, `enable`, `disable`, `logs`, `check`, `version`. `status` mostra serviço, versão, validade do `agent.toml` (`tarantula-agent check`; `3` = modelo do pacote ainda não preenchido) e o espaço livre do estado; `start` espera ficar ativo e, se a unidade falhar, manda ver `check` e `logs`. **Parar o AGENT não apaga o spool** (a coleta offline é preservada, DEC-014), mas ele **para de coletar** até ser religado. Em um host com o `tarantula-server` use `tarantula agent ...` (mesma lógica).

## Provado e não provado

**Provado** (em **contêiner Ubuntu 26.04 com systemd 259 como PID 1**, Podman sobre WSL; PostgreSQL 18.6, nginx e PHP 8.5 **reais** do apt; NATS 2.10.27 real do apt do Ubuntu): instalação dos três `.deb` montados por `packaging/deb/build-deb.sh` com o comando incluído; `tarantula setup` (dry-run e execução, e uma **segunda execução idempotente**); criação dos papéis do PostgreSQL com as credenciais geradas e conferência de que o login do runtime entra sem `SUPERUSER` nem `BYPASSRLS`; `tarantula-nats.service` real com JetStream em loopback; site nginx com certificado autoassinado de laboratório e `nginx -t`; `status`, `start`, `stop`, `restart`, `reload`, `logs`, `health`, `doctor`, `config show|check`, `upgrade-check`, `maintenance on --dry-run`, `stop all`/`start all` na ordem, o pool `tarantula-web` próprio com `/up` 200 e o `tarantula-agentctl`. Além disso, uma suíte de asserções (`packaging/ops/tests/run.sh`) com raiz falsa e `systemctl`/`journalctl` de mentira, e **dez mutações** dos predicados de segurança (`packaging/ops/tests/mutations.sh`) todas mortas; `shellcheck` limpo.

**Não provado:** máquina ou VM Ubuntu **nativa** (reinício do host, `apt` por repositório, ufw ativado, NTP real); o **SERVER, a WEB e o AGENT reais** (a prova usou binários de mentira: um `tarantula-server` de teste que só confere as credenciais no PostgreSQL e atende `/healthz/ready`, uma WEB mínima que só responde `/up` e um AGENT que recusa); `migrate` com migrações reais; `bootstrap`; `maintenance on|off` contra o SERVER real; o certificado de laboratório em navegador; Let's Encrypt; GPG/assinatura dos `.deb` (os artefatos são sem assinatura); a versão do NATS **2.15.1** (a do Ubuntu 26.04 é a 2.10.27, que **não** foi provada com o SERVER real); Ubuntu 24.04 com este comando (só o `os-release` foi simulado nos testes).
