# Imagens OCI do SERVER e da WEB (07-T4)

Parte do contrato da OND-07 (roadmap 3.7). Artefatos **sem assinatura e não destinados à distribuição** (DEC-133 / P-09); versão `0.1.0` (SemVer 0.x até o aceite G5, P-72). Código: `packaging/oci/**`, `packaging/common/entrypoint.sh`, `tools/package_oci.py`, `tools/package_common.py`. Comandos: `python -X utf8 tools/package_oci.py build|verify|clean [server|web|all]`.

## Contrato (o que a entrega promete)

| Requisito | Como é cumprido | Onde é verificado |
|---|---|---|
| Usuário não-root | `USER 10001:10001` nas duas imagens; binários e scripts do root, sem escrita | `verify`: usuário da imagem, uid do processo, `ps` |
| FS raiz somente leitura | estado só em volumes e `/tmp` (tmpfs); a imagem roda com `--read-only` | `verify`: escrita em `/usr`, `/etc`, código e raiz do estado é negada |
| Volumes explícitos | SERVER: `/var/lib/tarantula/artifacts` e `/var/lib/tarantula/data`; WEB: `/var/lib/tarantula-web` | `verify`: `Config.Volumes` igual ao conjunto esperado; marcador sobrevive à recriação do contêiner |
| Sem segredo embutido | nenhum `.env`, chave ou senha no contexto nem em `ENV`; só os **nomes** das variáveis lidas de arquivo (`TARANTULA_SECRET_ENV`) | `verify`: varredura do FS exportado da imagem + controle positivo (segredo, `.env` e chave PEM plantados são achados) |
| Healthcheck | SERVER: `GET /healthz/ready` em loopback por `bash` (`/dev/tcp`, sem curl); WEB: `wget /up` | `verify`: `podman healthcheck run` passa com PostgreSQL/NATS reais (SERVER) e FS somente leitura (WEB) |
| Imagens mínimas | multi-stage; nada de toolchain na imagem final (`rust`, `composer`, `node` ficam nos estágios) | tamanhos abaixo |
| Composição | `packaging/oci/compose/compose.yaml` (SERVER + WEB + PostgreSQL + NATS), `gen-secrets.sh`, `postgres-init.sh`, `nats.conf`, `env.example` | `verify`: a mesma topologia roda como pod; `compose.yaml` só tem conferência estática |
| WEB com CSP/cabeçalhos | são da aplicação (`SecurityHeaders`); o nginx não os repete | `verify`: `/login` traz CSP, `X-Frame-Options: DENY` e `nosniff` |

### Segredos por arquivo (`packaging/common/entrypoint.sh`)

O SERVER lê chaves (`TARANTULA_TOTP_KEY`, `..._ARTIFACT_KEY`, `..._PKI_KEY`, `..._CREDENTIAL_KEY`, `..._PACKAGE_SIGNING_KEY`, `..._RECORDING_KEY`) e as URLs de banco **só de variáveis de ambiente** (só o NATS e a chave S3 já têm `*_FILE` no produto); a WEB lê `APP_KEY` do ambiente. O entrypoint transforma `NOME_FILE=/caminho` em `NOME=<conteúdo>` no processo filho (sem gravar em disco, sem tocar variável fora de `TARANTULA_SECRET_ENV`). Falha fechada com saída 64: **nome inválido em `TARANTULA_SECRET_ENV`** (só `A-Z`, `0-9` e `_`, sem dígito no começo: o nome entra num `eval`; a lista é percorrida com `set -f`, sem curinga), variável e arquivo juntos, **`NOME_FILE` definido mas vazio**, arquivo ausente/ilegível ou vazio. O mesmo script serve ao `.deb` (07-T2).

### Desenho da composição (e por que o SERVER e a WEB dividem o espaço de rede)

`compose.yaml`: `postgres` numa rede interna (`internal: true`, sem saída), `server` nas redes `backend` e `edge`, e `web` e `nats` com `network_mode: "service:server"`. Motivo (limites do **produto**, nada foi alterado): o SERVER recusa escutar fora do loopback (`SERVER currently accepts loopback only`) e só aceita `nats://` sem TLS para o loopback; a WEB precisa de `127.0.0.1:8080` e o NATS de `127.0.0.1:4222` no mesmo espaço de rede.

**O que isso custa (dívida de desenho; a primeira redação dizia "PostgreSQL só do SERVER", o que não é verdade na rede).** Um contêiner em `network_mode: service:X` usa as redes de X: a WEB (PHP, a parte exposta ao proxy) e o NATS **alcançam o PostgreSQL** (5432 na `backend`) e a saída da `edge`. A `backend` é interna (sem saída para a internet) e o PostgreSQL não é publicado, mas **não há isolamento de rede entre a WEB e o banco**. O que protege o banco é a credencial: só o SERVER monta `database_url` (e `migrate` a do dono, `postgres` as de provisionamento); a WEB e o NATS não montam nenhum segredo do banco. Sem mudança de produto o SERVER precisa das duas redes (banco e publicação da porta), então não há como dar só a rede necessária. A checagem estática de `package_oci.py` calcula o que é de fato alcançável (herança do espaço de rede incluída): exige o conjunto `migrate, nats, postgres, server, web` e a ausência de segredo de banco na WEB e no NATS; mexer na topologia obriga a revisar este texto. Separar de verdade exige bind não-loopback no SERVER (atrás de proxy) ou TLS no NATS (dívida 1). A única porta publicada é a da WEB (`127.0.0.1:8081`); o canal de AGENTs (7443/7444) está comentado e desligado. O TLS é do proxy do operador (a WEB exige `APP_URL` https, DEC-104). Valores de exemplo são fictícios (`example.test`); os segredos nascem aleatórios em `gen-secrets.sh` (diretório 0700, arquivos 0444, fora do Git: `.gitignore` da pasta). Migração: contêiner de uso único `migrate` (perfil `migrate`) com a credencial do **dono** do schema, que o serviço nunca recebe.

## O que foi provado (executado em 13/11/2026, Podman 6.1 em WSL, imagens `rust:1.97.1-bookworm`, `debian:bookworm-slim`, `php:8.4-fpm-alpine`, `postgres:18.6`, `nats:2.15.1`)

Saída final de `python -X utf8 tools/package_oci.py verify all` (13/11/2026, depois da correção da revisão do Sênior, das mutações e da reconstrução das imagens): `-- 53/53 verificações passaram` (20 do SERVER, 20 da WEB, 13 estáticas do `compose.yaml`; a rodada original, antes da revisão, deu 47/47). Tamanhos (`podman image inspect`): SERVER 225 MB (124 MB sem `git`), WEB 132 MB; as etapas de compilação (`rust`, `composer`, `node`) ficam fora das imagens finais. Resumo do que cada verificação exercita de verdade:

- **SERVER**: o PostgreSQL 18.6 (somente leitura, capacidades mínimas) é provisionado pelo próprio `postgres-init.sh` do exemplo; nenhum papel do Tarântula é SUPERUSER/BYPASSRLS/CREATEROLE; `tarantula-server migrate` (uso único, FS somente leitura, não-root) aplica as 111 migrações; `config check` sai 0; o contêiner de serviço (NATS real na mesma topologia, token por arquivo) fica `ready` com `messaging: ok`; o volume de artefatos e o do PostgreSQL sobrevivem à recriação/reinício; o entrypoint recusa (saída 64) variável+arquivo juntos e arquivo ausente.
- **Contexto da WEB (D1)**: o contexto de build parte de `git ls-files` (só o que o Git rastreia, sem `.env`, testes nem configuração de teste) e é varrido por `APP_KEY=base64:` com valor, URL com senha (`://usuário:senha@`), bloco PEM e arquivos de segredo pelo nome; a varredura da imagem acha também `APP_KEY=base64:`. Provado num repositório Git temporário (nada do real é alterado): arquivo solto não rastreado (rascunho, nota com senha, banco local) não entra, o rastreado entra, e a varredura **acha** a APP_KEY e a URL com senha plantadas em arquivo rastreado sem acusar `APP_KEY=` vazio nem `${SENHA}`.
- **WEB**: sobe com FS somente leitura e `/tmp` em tmpfs; php-fpm e nginx rodam sem root; sem `APP_KEY` a imagem recusa subir (64); a morte do php-fpm derruba o contêiner (supervisão em `start.sh`); `composer.json`, `.env`, `artisan` e dotfiles não são servidos; sem `vendor/phpunit`, `pint`, `tests/` nem `node_modules` na imagem.

## O que NÃO foi provado

- `compose.yaml` **não foi executado**: não há provedor compose (docker-compose/podman-compose) nesta máquina. Só há conferência estática (`static_compose`: endurecimento, usuário, portas, ausência de segredo literal, topologia). A topologia equivalente foi exercitada como pod.
- Integração ponta a ponta WEB↔SERVER dentro da composição (login, chamadas REST): não exercitada; só os healthchecks e os cabeçalhos da WEB.
- Canal de AGENTs (gRPC/mTLS, PKI gerenciada) em contêiner: exige material de PKI; não exercitado.
- Varredura de vulnerabilidades da imagem (CVE) e reprodutibilidade bit a bit do build: sem ferramenta aprovada; **não executadas**.
- Windows/contêiner Windows: fora do escopo (contêiner Linux não comprova o binário Windows, DEC-040).
- Plataforma da matriz (P-70): rodou em Podman/WSL do desenvolvedor, não em Ubuntu Server 24.04/26.04 nativo; **não é homologação**.

## Dívidas e achados (para o Gerente; nada de produto foi alterado)

1. **SERVER só escuta em loopback e NATS sem TLS só em loopback** ⇒ SERVER e WEB/NATS precisam dividir o espaço de rede (acima). Separar em contêineres de redes distintas exige bind não-loopback no SERVER (atrás de proxy) ou TLS no NATS. Decisão de produto.
2. **Segredos só por variável de ambiente** (chaves e URLs de banco): o empacotamento contorna com `*_FILE` no entrypoint. Se o produto lesse `*_FILE` nativamente (como já faz com o NATS), o wrapper some.
3. **Lista de senhas bloqueadas assinada**: o SERVER não sobe sem ela e o repositório só tem fixture de teste; a lista real e a chave pública vêm do release (item de processo, fora do pacote). O teste gera uma lista descartável por execução.
4. **Imagens base por tag, não por digest** (`rust:1.97.1-bookworm`, `debian:bookworm-slim`, `postgres:18.6`, `nats:2.15.1`); fixar digests no release. A revisão do Sênior trocou as tags **flutuantes** da WEB por versão exata (`composer:2` → `2.11.2`, `node:22-alpine` → `22.23.5-alpine`, `php:8.4-fpm-alpine` → `8.4.27-fpm-alpine`; conferidas com `podman manifest inspect` em 13/11/2026) e o build do Vite roda `npm ci --ignore-scripts` (nenhum script de instalação de dependência; o build passou). `debian:bookworm-slim` segue rolante (dívida). O build do SERVER é offline com o registro de crates do host (`podman build -v`), o da WEB usa rede (composer/npm, versões e integridade pelos `*.lock`).
5. **`git` na imagem do SERVER** (exportação Git opcional, DEC-037): `ARG WITH_GIT=1` (padrão); com `WITH_GIT=0` a imagem cai de 225 MB para 124 MB (`podman image inspect`, 13/11/2026) e o SERVER mostra `git_unavailable`.
6. **NATS roda como o usuário da imagem de terceiros** (root dentro do contêiner, todas as capacidades removidas, FS somente leitura): a exigência de não-root vale para as imagens do Tarântula.
7. **WEB**: sem access log no nginx (abrir `/dev/stdout` falha para não-root; o proxy TLS registra); `client_max_body_size` padrão do nginx (1 MB) é menor que `upload_max_filesize` do PHP (2 MB): conferir se alguma tela envia arquivos maiores; `APP_VERSION` vem do build (`ARG VERSION`).
8. A versão do pacote (`0.1.0`) é uma constante em `tools/package_common.py`; os `Cargo.toml` não declaram `version` além de `0.1.0`.

## Mutações (pedidas pelo briefing: no máximo 6, só predicados de segurança)

Ver a seção "Mutações" de [07-T2-deb.md](07-T2-deb.md) (M1 e M4 são desta tarefa; o driver é o mesmo).

## Revisão do Sênior

Trilha `PKG2` (13/11/2026), correção dos achados do Sênior sobre o empacotamento. Verificação: `python -X utf8 tools/package_oci.py verify all` = `-- 53/53 verificações passaram`. Os itens de `.deb` (A1, D3, D4, D7, D8, D9) estão em [07-T2-deb.md](07-T2-deb.md). "Mutação" = predicado quebrado, verificação rodada, código restaurado e conferido por SHA-256.

| Achado | Status | O que mudou | Prova |
|---|---|---|---|
| **A2** `compose.yaml`/contrato diziam PostgreSQL "só do SERVER", mas WEB e NATS herdam as redes do SERVER (`network_mode: service:server`) | **Corrigido (texto + checagem); isolamento de rede = dívida de desenho** | Texto honesto no `compose.yaml` e em "Desenho da composição". Não dá para dar ao SERVER só a rede necessária sem mudança de produto (ele precisa de `backend` para o banco e de `edge` para publicar a porta). A checagem estática passou a calcular o que é de fato alcançável (herança do espaço de rede incluída): exige que alcancem o banco exatamente `migrate, nats, postgres, server, web` e que WEB e NATS **não montem segredo do banco** (o SERVER sim: controle positivo) | Mutações **mortas**: `database_url` montado na WEB (falha "o que protege o banco é a credencial"); NATS fora do espaço de rede do SERVER (falham o conjunto alcançável e "dividem o espaço de rede") |
| **D1** contexto da WEB por exclusão; sem varredura de `APP_KEY`/URL com senha | **Corrigido** | `package_common.web_context` usa `git ls-files` (allowlist); `scan_context` varre o contexto (APP_KEY `base64:` com valor, URL com senha, PEM, arquivos de segredo) e interrompe o build; a varredura da imagem acha também `APP_KEY=base64:` | Verificações 3 do `verify_web_context` e o controle positivo da imagem (plantada `/srv-appkey.txt`). Mutações **mortas**: contexto por `rglob` (o `rascunho.txt` solto entra); regex da `APP_KEY` quebrada (`base65:`) |
| **D2** `entrypoint.sh`: nome em `eval` sem validação; `NOME_FILE=` vazio passava | **Corrigido** | `case` recusa nome fora de `[A-Z0-9_]` (ou com dígito inicial) com saída 64, `set -f` evita curinga, `${NOME_FILE+x}` distingue "definido e vazio" (saída 64) de "ausente" | Verificação no SERVER (imagem) e no `.deb`: o nome `X};exit${IFS}7;:${Y` sai 64 (sem a validação sairia por injeção), curinga `*` sai 64, `NOME_FILE=` vazio sai 64, e o controle positivo entrega o valor. Mutações **mortas**: `case` desativado (injeção=2, curinga=2); `+x` trocado por `:+x` (vazio=0) |
| **D5 (parcial)** tags flutuantes | **Corrigido na WEB** | `composer:2.11.2`, `node:22.23.5-alpine`, `php:8.4.27-fpm-alpine` (versões lidas das imagens locais e conferidas com `podman manifest inspect`); `npm ci --ignore-scripts` | `build all` passou e `verify all` 53/53. Digests e `debian:bookworm-slim` rolante seguem dívida |
| **D6** `podman volume rm tarantula-release-target` | **Corrigido (linha era no-op)** | O cache de `--mount=type=cache,id=...` não é volume do Podman: vive em `/var/tmp/buildah-cache-<uid>/` (na máquina Podman). Nenhum comando do `podman` o apaga; a linha foi removida e o comentário em `clean()` diz onde está e como liberar (`podman machine ssh 'rm -rf /var/tmp/buildah-cache-$(id -u)'`, sem build em curso) | Inspeção: o diretório existe (1,4 GB depois do build do SERVER) e `podman volume ls` nunca teve o nome |

Permanecem como dívida documentada (decisão do Gerente, sem correção nesta trilha): NATS como root dentro do contêiner (imagem de terceiros, capacidades removidas); digests das imagens base no release; SERVER só no loopback (consequência: WEB e NATS no mesmo espaço de rede, A2).
