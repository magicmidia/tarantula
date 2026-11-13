# Pacotes `.deb` do SERVER, do AGENT e da WEB (07-T2)

Parte do contrato da OND-07 (roadmap 3.7). Artefatos **sem assinatura e não destinados à distribuição** (DEC-133 / P-09); versão `0.1.0-1` (SemVer 0.x até o aceite G5, P-72). Código: `packaging/deb/**`, `packaging/common/entrypoint.sh`, `tools/package_deb.py`. Comandos (depois de `package_oci.py build`, que produz os binários e a aplicação da WEB): `python -X utf8 tools/package_deb.py build|verify|clean [--releases 24.04,26.04] [--only server|systemd|web]`. O `.msi` (Windows) está **fora** desta tarefa: aguarda o aceite do EULA do WiX (DEC-133).

Os `.deb` são montados com `dpkg-deb` num contêiner Debian (`packaging/deb/Containerfile`, `build-deb.sh`): nada depende do Windows. Os binários são os do estágio `builder` da imagem do SERVER (release, `rust:1.97.1-bookworm`, glibc 2.36; as dependências dos pacotes pedem `libc6 >= 2.36`, satisfeita pelo Ubuntu 24.04 e 26.04).

## Contrato

| Pacote | Conteúdo | Decisões embutidas |
|---|---|---|
| `tarantula-server` (amd64) | `/usr/bin/tarantula-server`, `/usr/bin/tarantula` (CLI/TUI), `entrypoint.sh`, unidade `tarantula-server.service`, `/etc/tarantula-server/server.env` (conffile) | usuário de sistema `tarantula-server` sem login; `/etc/tarantula-server` 0750 root:grupo (statoverride); `secrets/` 0750 root:grupo (arquivos 0640 do operador); `/var/lib/tarantula-server` 0750 com `artifacts/` e `data/` separados; logs no journald (nada grava arquivo de log) |
| `tarantula-agent` (amd64) | `/usr/bin/tarantula-agent`, unidade `tarantula-agent.service`, `/etc/tarantula-agent/agent.toml` (conffile, modelo **inválido de propósito**) | usuário `tarantula-agent`; estado `/var/lib/tarantula-agent` **0700** (o AGENT recusa qualquer acesso de grupo/outros); segredo mestre por `LoadCredentialEncrypted` (modelo de `agent-servico.md`); `Depends: systemd` |
| `tarantula-web` (all) | aplicação Laravel só leitura em `/usr/share/tarantula-web` (`.env` é link para o conffile), `/etc/tarantula-web/web.env` (conffile, root:www-data 0640, guarda a `APP_KEY`), `/etc/nginx/sites-available/tarantula-web` (conffile, **não habilitado** pelo pacote) | `Depends: nginx, php-fpm (>= 2:8.4), php-cli, php-sqlite3, php-mbstring, php-xml, php-curl`; estado gravável em `/var/lib/tarantula-web` (SQLite local, storage e logs) |

Regras comuns de ciclo de vida (maintainer scripts em `packaging/deb/<pacote>/`):

- **Instalação** cria usuário e diretórios, **não** habilita, inicia nem inscreve nada e **não** cria segredos. Só faz `daemon-reload`.
- **Atualização**: o `prerm` PARA o serviço (marca `/run/<pacote>.was-active`); o `postinst` NÃO o reinicia (um binário novo contra o banco antigo falha: README do SERVER) e avisa o operador. **Quem roda a migração é o operador**, pelo caminho que já existe: `tarantula-server migrate` com `TARANTULA_MIGRATION_DATABASE_URL` (credencial do dono do schema, que o serviço nunca recebe), com o SERVER parado. O pacote não migra. A WEB migra apenas o próprio SQLite local (`php artisan migrate`), como a imagem OCI. Alterações do administrador nos conffiles são preservadas (`--force-confold`; sem a opção o dpkg pergunta).
- **`remove`**: tira binários e unidade e **nunca** apaga configuração, segredos, dados, spool nem usuário.
- **`purge`**: o dpkg apaga os conffiles. **Estado, segredos e usuário só são apagados com `TARANTULA_PURGE_DATA=yes` no ambiente do comando** (`TARANTULA_PURGE_DATA=yes dpkg --purge tarantula-server`); sem a variável o `postrm` mantém tudo e diz o que ficou e como apagar. As chaves não se recuperam e o spool do AGENT tem resultados ainda não sincronizados (DEC-025), por isso o apagamento é explícito.
- **Unidades** (`tarantula-server.service`, `tarantula-agent.service`): `ExecStartPre` valida a configuração (`config check`/`check`; falha fechada), `Restart=on-failure` com `StartLimitBurst=5` em 300 s, e sandbox: `NoNewPrivileges`, `ProtectSystem=strict`, `ProtectHome`, `PrivateTmp/Devices`, `Protect*`, `MemoryDenyWriteExecute`, `CapabilityBoundingSet=` vazio, `RestrictAddressFamilies`, `SystemCallFilter=@system-service` sem `@privileged @resources`. O AGENT não usa `ProcSubset=pid` (lê `/proc/net/arp`); o AGENT acrescenta `RestartPreventExitStatus=2 3 4 5 6 7 8` (códigos de `agent-servico.md`).

## O que foi provado (executado em 13/11/2026 em contêineres Ubuntu 24.04.5 e 26.04 sob Podman)

Saída final de `python -X utf8 tools/package_deb.py verify` (13/11/2026): `-- 86/86 verificações passaram` (Ubuntu 24.04: 22 do SERVER/AGENT + 14 com systemd real + 1 da WEB; Ubuntu 26.04: 22 + 14 + 13). Tamanhos: `tarantula-server` 10,9 MB, `tarantula-agent` 5,2 MB, `tarantula-web` 4,3 MB. Em cada release:

- **Instalação por `apt`** com dependências resolvidas; usuários de sistema com shell `nologin` e uid < 1000; donos e modos dos diretórios (`stat`); binários e unidades `root:root` 755/644; conffiles registrados no dpkg; a instalação não habilita nem inicia nada.
- **Os binários rodam como o usuário do serviço na glibc da matriz** (`config check` falha fechado sem configuração, saída 4; com a configuração mínima o mesmo comando sai 0; o AGENT recusa o modelo, saída 3); o entrypoint do pacote lê os segredos por arquivo como o grupo do serviço e **outro usuário não lê** os segredos.
- **Ciclo de vida** com um `systemctl` de mentira (registra as chamadas): `remove`, reinstalação, upgrade 0.1.0-1 → 0.1.1-1 (com conffile do pacote alterado e edição do administrador preservada), `purge` sem e com `TARANTULA_PURGE_DATA`. Dados, segredos, spool e usuários sobrevivem a `remove`/upgrade/purge-sem-variável; a unidade ativa é parada e **nunca** reiniciada nem habilitada pelo pacote.
- **`systemd-analyze verify`** aceita as duas unidades (systemd 255 no 24.04, 259 no 26.04), com controle positivo (uma unidade com `ExecStart` relativo é recusada); `systemd-analyze security --offline` informa a exposição (1.2 OK nas duas; número informativo).
- **systemd REAL como PID 1** (contêiner Podman com `--systemd=always`, PostgreSQL do próprio Ubuntu, migração pelo comando do operador): a unidade sobe sandboxada e `/healthz/ready` dá 200; o processo roda como `tarantula-server` com `NoNewPrivs=1`, `Seccomp=2` e `CapEff=0`; `ProtectSystem=strict` de fato (o serviço vê `/` somente leitura e só o estado gravável; o PID 1 vê `/` gravável: controle); `kill -9` é seguido de reinício automático; o upgrade com o serviço ativo o deixa **parado** (e o dado persiste); sem o segredo a unidade falha fechada e o limite de partida a deixa `failed` (sem laço infinito); o AGENT com o modelo de configuração não sobe e não reinicia em laço; `remove` com o serviço ativo para e mantém dados e usuário. O contêiner de teste recebe `SYS_ADMIN` e `SYS_PTRACE` (só nele): sem `SYS_ADMIN` o systemd **ignora em silêncio** `ProtectSystem`/`PrivateTmp` em contêiner sem privilégio.
- **WEB** (Ubuntu 26.04, PHP 8.5.4, nginx e php-fpm do Ubuntu): `apt` resolve as dependências; app root:root, `.env` é link para o conffile; `web.env` root:www-data 0640; o `postinst` migrou o SQLite local; `nginx -t` aceita o site; sem `APP_KEY` a aplicação responde 500 (falha fechada; controle negativo) e com ela `/up` responde 200; CSP, `X-Frame-Options` e `nosniff` chegam pelo nginx do pacote; `composer.json`, `.env` e `artisan` não são servidos; `remove`/`purge` com e sem `TARANTULA_PURGE_DATA`.

## O que NÃO foi provado

- **Reinício do host, ensaio de 30 dias, nativo fora de contêiner**: não executados. Os testes rodam em contêiner sob Podman/WSL, **não** em Ubuntu Server nativo (P-70): não são homologação por combinação.
- A unidade da **WEB** não tem unidade própria (nginx e php-fpm são do Ubuntu); em Ubuntu o `php-fpm` foi iniciado à mão e o `ExecStartPost` que cria `/run/php/php-fpm.sock` (`php-fpm-socket-helper`) foi chamado à mão, sem systemd.
- **Ubuntu 24.04 e a WEB**: o pacote **não é instalável** (ver achado 1); o teste prova a recusa do `apt`, não o funcionamento.
- `tarantula-server bootstrap` e `tarantula-agent init`/`enroll` pelo `systemd-run`: descritos em `README.Debian` e **não exercitados** (exigem terminal interativo, token e PKI).
- Upgrade com migrações novas (só há uma versão de schema nos dois pacotes), instalação via repositório APT (`apt install tarantula-server` sem arquivo local) e assinatura (DEC-133): não aplicáveis ou não feitos.
- `lintian`/`debsums` não rodaram (não estão na imagem); o `md5sums` é gerado, mas não conferido por `debsums`.

## Dívidas e achados (para o Gerente; nada de produto foi alterado)

1. **A WEB exige PHP >= 8.4.1** (16 pacotes Symfony travados em `composer.lock` pedem `>=8.4.1`), embora o `composer.json` declare `^8.3`. Ubuntu 24.04 traz PHP 8.3: `tarantula-web` **não instala** nele sem uma fonte de PHP 8.4+; o Ubuntu 26.04 traz 8.5 e funciona. Decisões possíveis: restringir o `.deb` da WEB ao 26.04 (e usar a imagem OCI no 24.04), ou fixar um PHP de terceiros. Ajustar o `composer.json` para refletir a exigência real também é do Gerente.
2. **`Restart=on-failure` também recomeça após falha de `ExecStartPre`**: configuração inválida do SERVER tenta até 5 vezes em 300 s e para em `failed` (provado). O SERVER sai sempre com 1 (não distingue configuração de falha transitória), então não há `RestartPreventExitStatus` como no AGENT; se houver códigos distintos, vale usá-lo.
3. **Política de upgrade**: o serviço fica parado depois do upgrade até o operador migrar e iniciar (escolha conservadora deste pacote, porque não há como o pacote saber se o schema mudou sem a credencial do dono). Se o Gerente preferir reinício automático, a alternativa é o `postinst` chamar `tarantula-server migrate status` (somente leitura) e reiniciar só com `up_to_date`.
4. **`purge` não apaga dados por padrão** (convenção Debian é o contrário): decisão deste pacote pelo risco (chaves não se recuperam; spool pendente). Alterar é trocar um `if` no `postrm`.
5. **Sem `/var/log` próprio**: os binários escrevem em stderr (journald) e a WEB em `storage/logs` (`/var/lib/tarantula-web`). O briefing citava um diretório de logs separado; nada grava nele hoje.
6. **Lista de senhas bloqueadas assinada**: o pacote não a traz (o SERVER não sobe sem ela); vem do release.
7. **`APP_VERSION` da WEB** fica no padrão `0.1.0` (o conffile não pode levar a versão sem pedir conflito a cada upgrade): ao mudar a versão, definir `APP_VERSION` em `web.env`.
8. **Descoberta ICMP do AGENT** exige o grupo dentro de `net.ipv4.ping_group_range` (sysctl do host; o pacote não o altera).
9. `Depends: libc6 (>= 2.36)` é o piso do contêiner de build, não uma medição do piso real.
10. **`.gitattributes` (fora desta trilha)**: só `*.sh`, `*.md`, `*.yaml`... têm `eol=lf`; `postinst`/`prerm`/`postrm`, `control`, `Containerfile`, `*.service`, `*.conf`, `*.env` ficam CRLF numa cópia de trabalho do Windows (`core.autocrlf=true`). O contexto de build normaliza tudo para LF (`package_common.lf_copy`), então o artefato sai certo; um `packaging/** text eol=lf` no `.gitattributes` tiraria o aviso do Git e evitaria script CRLF em checkout manual.
11. Artefatos de trabalho ficam em `.local/package/` (ignorado pelo Git): os `.deb` em `.local/package/debs/<versão>/` (63 MB no total com os diretórios de contexto, que o ambiente não deixou apagar). As imagens finais `localhost/tarantula-server:0.1.0` e `localhost/tarantula-web:0.1.0` ficaram no Podman; `python -X utf8 tools/package_oci.py clean` e `package_deb.py clean` removem tudo.

## Mutações (no máximo 6, só predicados de segurança)

Driver de trabalho fora do repositório (quebra um predicado, rebuilda a imagem ou os `.deb`, roda a verificação, restaura e confere o SHA-256 do arquivo). Rodada de 13/11/2026; todas restauradas com hash idêntico. M1 e M4 são da tarefa 07-T4.

| # | Predicado quebrado | Arquivo | Resultado | Verificação que falhou |
|---|---|---|---|---|
| M1 | processo da imagem do SERVER como root (`USER 0:0`) | `packaging/oci/server/Containerfile` | **morta** (15/19 passam) | "usuário padrão não é root", "processo roda como uid 10001", escrita no volume |
| M2 | `remove` apaga `/var/lib/tarantula-server` | `packaging/deb/server/postrm` | **morta** (18/22) | "`remove` ... NÃO apaga dados" e as três seguintes (reinstalar, upgrade, purge) |
| M3 | `purge` ignora `TARANTULA_PURGE_DATA` (sempre apaga) | `packaging/deb/server/postrm` | **morta** (21/22) | "`purge` SEM TARANTULA_PURGE_DATA ... mantém dados, segredos, spool e usuários" |
| M4 | segredo em `ENV` da imagem (`TARANTULA_TOTP_KEY=<64 hex>`) | `packaging/oci/server/Containerfile` | **morta** (11/19) | "nenhuma variável de segredo com valor na imagem" (e o entrypoint recusa a subida) |
| M5 | diretório de segredos `0755` em vez de `0750` | `packaging/deb/server/postinst` | **morta** (21/22) | "`/etc/tarantula-server` 0750 ... e `secrets/` 0750" |
| M6 | `NoNewPrivileges=no` na unidade do SERVER | `packaging/deb/server/tarantula-server.service` | **sobreviveu na 1ª rodada** (13/13), **morta na 2ª** (13/14) | 1ª: o efeito `NoNewPrivs=1` continua porque `SystemCallFilter`/`MemoryDenyWriteExecute` o implicam (mutante equivalente no efeito). Virou teste: `systemctl show` confere as propriedades CARREGADAS (`NoNewPrivileges`, `ProtectSystem`, `ProtectHome`, `PrivateTmp`, `PrivateDevices`, `MemoryDenyWriteExecute`, `RestrictSUIDSGID`, `LockPersonality`, `ProtectKernelModules`) |

Sobrevivência parcial registrada: M5 só é pega pela conferência de modo do diretório; o teste "outro usuário não lê os segredos" continua verde (o arquivo `0640 root:grupo` já o protege: camada redundante deliberada). Não houve mutação nos testes da WEB nem na conferência estática da composição (limite de 6).

## Revisão do Sênior

Pendente (permissões, segredos, unidades). Registrar aqui os achados e os testes/mutações que cada um gerou.
