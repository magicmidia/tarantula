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

O SERVER lê chaves (`TARANTULA_TOTP_KEY`, `..._ARTIFACT_KEY`, `..._PKI_KEY`, `..._CREDENTIAL_KEY`, `..._PACKAGE_SIGNING_KEY`, `..._RECORDING_KEY`) e as URLs de banco **só de variáveis de ambiente** (só o NATS e a chave S3 já têm `*_FILE` no produto); a WEB lê `APP_KEY` do ambiente. O entrypoint transforma `NOME_FILE=/caminho` em `NOME=<conteúdo>` no processo filho (sem gravar em disco, sem tocar variável fora de `TARANTULA_SECRET_ENV`). Falha fechada com saída 64: variável e arquivo juntos, arquivo ausente/ilegível ou vazio. O mesmo script serve ao `.deb` (07-T2).

### Desenho da composição (e por que o SERVER e a WEB dividem o espaço de rede)

`compose.yaml`: `postgres` numa rede interna (`internal: true`, sem saída), `server` nas redes `backend` e `edge`, e `web` e `nats` com `network_mode: "service:server"`. Motivo (limites do **produto**, nada foi alterado): o SERVER recusa escutar fora do loopback (`SERVER currently accepts loopback only`) e só aceita `nats://` sem TLS para o loopback; a WEB precisa de `127.0.0.1:8080` e o NATS de `127.0.0.1:4222` no mesmo espaço de rede. A única porta publicada é a da WEB (`127.0.0.1:8081`); o canal de AGENTs (7443/7444) está comentado e desligado. O TLS é do proxy do operador (a WEB exige `APP_URL` https, DEC-104). Valores de exemplo são fictícios (`example.test`); os segredos nascem aleatórios em `gen-secrets.sh` (diretório 0700, arquivos 0444, fora do Git: `.gitignore` da pasta). Migração: contêiner de uso único `migrate` (perfil `migrate`) com a credencial do **dono** do schema, que o serviço nunca recebe.

## O que foi provado (executado em 13/11/2026, Podman 6.1 em WSL, imagens `rust:1.97.1-bookworm`, `debian:bookworm-slim`, `php:8.4-fpm-alpine`, `postgres:18.6`, `nats:2.15.1`)

Saída final de `python -X utf8 tools/package_oci.py verify all` (13/11/2026, depois das mutações e da reconstrução das imagens): `-- 47/47 verificações passaram` (19 do SERVER, 17 da WEB, 11 estáticas do `compose.yaml`). Tamanhos (`podman image inspect`): SERVER 225 MB (124 MB sem `git`), WEB 132 MB; as etapas de compilação (`rust`, `composer`, `node`) ficam fora das imagens finais. Resumo do que cada verificação exercita de verdade:

- **SERVER**: o PostgreSQL 18.6 (somente leitura, capacidades mínimas) é provisionado pelo próprio `postgres-init.sh` do exemplo; nenhum papel do Tarântula é SUPERUSER/BYPASSRLS/CREATEROLE; `tarantula-server migrate` (uso único, FS somente leitura, não-root) aplica as 111 migrações; `config check` sai 0; o contêiner de serviço (NATS real na mesma topologia, token por arquivo) fica `ready` com `messaging: ok`; o volume de artefatos e o do PostgreSQL sobrevivem à recriação/reinício; o entrypoint recusa (saída 64) variável+arquivo juntos e arquivo ausente.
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
4. **Imagens base por tag, não por digest** (`rust:1.97.1-bookworm`, `debian:bookworm-slim`, `php:8.4-fpm-alpine`, `composer:2`, `node:22-alpine`, `postgres:18.6`, `nats:2.15.1`); fixar digests no release. O build do SERVER é offline com o registro de crates do host (`podman build -v`), o da WEB usa rede (composer/npm, versões e integridade pelos `*.lock`).
5. **`git` na imagem do SERVER** (exportação Git opcional, DEC-037): `ARG WITH_GIT=1` (padrão); com `WITH_GIT=0` a imagem cai de 225 MB para 124 MB (`podman image inspect`, 13/11/2026) e o SERVER mostra `git_unavailable`.
6. **NATS roda como o usuário da imagem de terceiros** (root dentro do contêiner, todas as capacidades removidas, FS somente leitura): a exigência de não-root vale para as imagens do Tarântula.
7. **WEB**: sem access log no nginx (abrir `/dev/stdout` falha para não-root; o proxy TLS registra); `client_max_body_size` padrão do nginx (1 MB) é menor que `upload_max_filesize` do PHP (2 MB): conferir se alguma tela envia arquivos maiores; `APP_VERSION` vem do build (`ARG VERSION`).
8. A versão do pacote (`0.1.0`) é uma constante em `tools/package_common.py`; os `Cargo.toml` não declaram `version` além de `0.1.0`.

## Mutações (pedidas pelo briefing: no máximo 6, só predicados de segurança)

Ver a seção "Mutações" de [07-T2-deb.md](07-T2-deb.md) (M1 e M4 são desta tarefa; o driver é o mesmo).

## Revisão do Sênior

Pendente (segredos, usuário, composição). Registrar aqui os achados e os testes/mutações que cada um gerou.
