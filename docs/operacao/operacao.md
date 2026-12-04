# Operação

Parte de [docs/operacao](README.md). Serviços, configuração, logs, métricas, diagnóstico, manutenção, upgrade, terminal remoto e busca. Para instalar, veja [instalacao.md](instalacao.md); para quando algo falha, [runbooks.md](runbooks.md); para copiar e restaurar, [backup-restauracao.md](backup-restauracao.md).

## Serviços e systemd (pacotes `.deb`)

| Unidade | O que roda | Observações |
|---|---|---|
| `tarantula-server.service` | `tarantula-server serve` (via `entrypoint.sh`, que lê os segredos por arquivo) | usuário `tarantula-server`; lê `/etc/tarantula-server/server.env`; **só sobe se esse arquivo existir** (`ConditionPathExists`) |
| `tarantula-agent.service` | `tarantula-agent run` | usuário `tarantula-agent`; segredo mestre por `LoadCredentialEncrypted` |
| `tarantula-web.service` | pool PHP-FPM **próprio** da WEB | o nginx do Ubuntu continua sendo o do sistema; o site não é habilitado pelo pacote |

Comportamento comum (provado em contêiner com systemd real; veja [compatibilidade.md](compatibilidade.md)):

- `ExecStartPre` valida a configuração (`tarantula-server config check` / `tarantula-agent check`): **configuração inválida = o serviço não sobe** (falha fechada). `Restart=on-failure` com espera de 5 s e `StartLimitBurst=5` em 300 s: depois de 5 falhas em 5 minutos a unidade fica `failed` (sem laço infinito); o SERVER sai sempre com código 1, então não distingue configuração de falha transitória; o AGENT acrescenta `RestartPreventExitStatus=2 3 4 5 6 7 8` (configuração, identidade, segredo, store, raiz, tempo e instância já em uso não melhoram sozinhos).
- Sandbox: `NoNewPrivileges`, `ProtectSystem=strict`, `ProtectHome`, `PrivateTmp`, `PrivateDevices`, `CapabilityBoundingSet=` vazio, `MemoryDenyWriteExecute`, `RestrictAddressFamilies`, `SystemCallFilter=@system-service` sem `@privileged @resources`. O AGENT não usa `ProcSubset=pid` (lê `/proc/net/arp`).
- **Instalar e atualizar o pacote não reinicia o SERVER** (um binário novo contra o banco antigo falha): veja [Upgrade](#upgrade). **O AGENT é religado** se estava ativo.
- `remove` mantém configuração, segredos, dados, spool e usuário. `purge` só apaga estado, segredos e usuário com `TARANTULA_PURGE_DATA=yes` (**irreversível**: as chaves não se recuperam e o spool do AGENT tem resultados ainda não sincronizados).

```bash
systemctl status tarantula-server
systemctl restart tarantula-server
journalctl -u tarantula-server
journalctl -u tarantula-agent
```

**Comando de operação `tarantula`** (pacote `tarantula-server`, `/usr/sbin/tarantula`; referência em [comando-tarantula.md](comando-tarantula.md)): encapsula o que está acima com a ordem certa e redação de segredos. `sudo tarantula status` (serviço, versão, prontidão, migrações pendentes só leitura, disco), `sudo tarantula start all|stop all` (postgres → nats → server → web e a inversa, esperando ficar pronto), `sudo tarantula web restart` (só o pool próprio; **nunca** o `php-fpm` do Ubuntu), `sudo tarantula server logs -n 50`, `sudo tarantula health` e `sudo tarantula doctor` (saída `0`/`1`/`2`), `sudo tarantula config show|check` e `sudo tarantula upgrade-check`. No host que só tem o AGENT: `sudo tarantula-agentctl status|start|stop|logs`. Provado em contêiner Ubuntu 26.04 com systemd real e binários de mentira; **não** em máquina nativa nem com o SERVER real.

Se o PostgreSQL reinicia, o SERVER **sai sozinho** (código 1, cerca de 12 s depois, falha fechada) e precisa do gerenciador de serviço para voltar: com `Restart=on-failure` ele volta; um `serve` em primeiro plano não [fonte: docs/desenvolvimento/homologacao/carga-2026-11-13.md "o **SERVER saiu sozinho** (código 1)"].

## Variáveis de ambiente

Tabela **gerada** do código-fonte: toda variável `TARANTULA_*` lida por código de produção do SERVER, do AGENT, da CLI, da WEB e dos pacotes aparece aqui, com o arquivo onde é lida; a descrição vem de `docs/operacao/variaveis.json` e `python -X utf8 tools/check_docs.py` falha se uma variável nova ficar sem descrição ou se a tabela envelhecer. A WEB também lê variáveis do Laravel sem prefixo (`APP_KEY`, `APP_URL`, `TRUSTED_PROXIES`, `SESSION_*`, `LOG_*`): o conffile `/etc/tarantula-web/web.env` e `Tarantula-WEB/.env.example` as listam.

Regras: **segredo nunca vai em argumento de linha de comando** nem em variável de um serviço sem necessidade; os pacotes recebem segredos por `NOME_FILE=caminho` (arquivo 0640 do grupo do serviço, 0600 para a credencial do dono do schema), que o `entrypoint.sh` converte em `NOME` **só no processo filho** (nome inválido, variável e arquivo juntos, arquivo ausente ou vazio: saída 64). O SERVER só lê chaves e URLs de banco do ambiente; só o NATS e a chave secreta S3 têm `*_FILE` nativo.

<!-- gerado:variaveis:inicio -->
| Variável | Componente | Lida em | O que é |
|---|---|---|---|
| `TARANTULA_AGENT_BIND` | SERVER, pacote/imagem | `Tarantula-SERVER/src/main.rs`<br>`Tarantula-SERVER/src/server_config.rs`<br>(+4) | Endereço do canal de AGENTs (gRPC/mTLS), por exemplo `0.0.0.0:7443`. Ausente = canal desligado (sem coleta, artefatos, retenção, Git, S3). O `config check` assume 127.0.0.1:7443 quando só ele é avaliado. |
| `TARANTULA_AGENT_CLIENT_CA` | SERVER, pacote/imagem | `Tarantula-SERVER/src/pki/config.rs`<br>`packaging/deb/server/server.env`<br>(+2) | Modo `external` da PKI: arquivo PEM da CA do operador que assina os certificados de cliente dos AGENTs. Não combina com `TARANTULA_PKI_DIR` (um modo por instalação; configurar os dois falha fechado). |
| `TARANTULA_AGENT_TLS_CERT` | SERVER, pacote/imagem | `Tarantula-SERVER/src/pki/config.rs`<br>`packaging/deb/server/server.env`<br>(+2) | Certificado TLS de servidor do canal de AGENTs (PEM). Vem de uma CA do operador, a âncora de confiança do AGENT. |
| `TARANTULA_AGENT_TLS_KEY` | SERVER, pacote/imagem | `Tarantula-SERVER/src/pki/config.rs`<br>`packaging/deb/server/server.env`<br>(+2) | Chave privada do certificado do canal de AGENTs (arquivo 0640 do grupo do serviço). |
| `TARANTULA_ARTIFACT_DIR` | SERVER, pacote/imagem | `Tarantula-SERVER/crates/winsvc/src/acl.rs`<br>`Tarantula-SERVER/src/backup.rs`<br>(+6) | Diretório dos artefatos (cópia canônica local, DEC-044). Exigido com o canal de AGENTs; fora da árvore de qualquer outro serviço. Na imagem OCI: `/var/lib/tarantula/artifacts`. |
| `TARANTULA_ARTIFACT_KEY` | SERVER, pacote/imagem | `Tarantula-SERVER/src/bootstrap.rs`<br>`Tarantula-SERVER/src/key_rotation.rs`<br>(+5) | Chave dos artefatos de configuração (64 hex, distinta das demais). Obrigatória com o canal de AGENTs. Em pacote/imagem entra por `TARANTULA_ARTIFACT_KEY_FILE`. |
| `TARANTULA_ARTIFACT_KEY_FILE` | pacote/imagem | `packaging/deb/server/server.env`<br>`packaging/oci/compose/compose.yaml`<br>(+1) | Arquivo com a chave dos artefatos (o entrypoint a transforma em `TARANTULA_ARTIFACT_KEY` no processo filho). |
| `TARANTULA_ARTIFACT_MAX_BYTES` | SERVER | `Tarantula-SERVER/src/artifact_service.rs` | Teto por artefato em bytes (de 1 a 2^40). Presente e inválido impede a subida. |
| `TARANTULA_ARTIFACT_S3_ACCESS_KEY_ID` | SERVER | `Tarantula-SERVER/src/artifact_s3.rs` | S3 opcional (DEC-044): identificador da chave de acesso. O S3 nunca substitui a cópia local. |
| `TARANTULA_ARTIFACT_S3_ADDRESSING` | SERVER | `Tarantula-SERVER/src/artifact_s3.rs` | S3: `path` ou `virtual` (outro valor impede a subida). |
| `TARANTULA_ARTIFACT_S3_ALLOW_PRIVATE` | SERVER | `Tarantula-SERVER/src/artifact_s3.rs` | S3: `true` só quando o endpoint está em rede privada (padrão: recusa endereços privados). Valor diferente de true/false impede a subida. |
| `TARANTULA_ARTIFACT_S3_BUCKET` | SERVER | `Tarantula-SERVER/src/artifact_s3.rs` | S3: nome do bucket. |
| `TARANTULA_ARTIFACT_S3_CA_FILE` | SERVER | `Tarantula-SERVER/src/artifact_s3.rs` | S3: CA adicional (PEM) para um endpoint compatível com certificado próprio. |
| `TARANTULA_ARTIFACT_S3_ENDPOINT` | SERVER | `Tarantula-SERVER/src/artifact_s3.rs` | S3: endpoint (https) do serviço S3 ou compatível. |
| `TARANTULA_ARTIFACT_S3_MAX_OBJECT_BYTES` | SERVER | `Tarantula-SERVER/src/artifact_s3.rs` | S3: teto de bytes por objeto (número). |
| `TARANTULA_ARTIFACT_S3_PREFIX` | SERVER | `Tarantula-SERVER/src/artifact_s3.rs` | S3: prefixo das chaves dos objetos. |
| `TARANTULA_ARTIFACT_S3_REGION` | SERVER | `Tarantula-SERVER/src/artifact_s3.rs` | S3: região de assinatura. |
| `TARANTULA_ARTIFACT_S3_SECRET_ACCESS_KEY` | SERVER | `Tarantula-SERVER/src/artifact_s3.rs` | S3: chave secreta. Prefira `..._FILE`; as duas juntas são recusadas. |
| `TARANTULA_ARTIFACT_S3_SECRET_ACCESS_KEY_FILE` | SERVER, pacote/imagem | `Tarantula-SERVER/src/artifact_s3.rs`<br>`packaging/common/entrypoint.sh` | S3: arquivo com a chave secreta (somente-escrita; nunca lida de volta pela API). |
| `TARANTULA_ARTIFACT_S3_TIMEOUT_SECONDS` | SERVER | `Tarantula-SERVER/src/artifact_s3.rs` | S3: prazo por requisição em segundos (número). |
| `TARANTULA_ASCII` | CLI | `Tarantula-SERVER/crates/cli/src/tui/text.rs`<br>`Tarantula-SERVER/crates/cli/src/tui/view.rs` | CLI/TUI: desenha só com ASCII (terminal sem Unicode). Qualquer valor presente liga. |
| `TARANTULA_BACKUP_DATABASE_URL` | SERVER | `Tarantula-SERVER/src/backup.rs` | `backup create`/`check`: URL de um papel privilegiado (superusuário ou BYPASSRLS com leitura total; a RLS filtra o `pg_dump` de qualquer outro e o comando falha). Segredo: não vai em argumento. |
| `TARANTULA_CONFIG_DIR` | CLI | `Tarantula-SERVER/crates/cli/src/app.rs` | CLI: diretório de configuração (perfis e credencial armazenada) quando o padrão do sistema não é achado. |
| `TARANTULA_CREDENTIAL_KEY` | SERVER, pacote/imagem | `Tarantula-SERVER/src/bootstrap.rs`<br>`Tarantula-SERVER/src/credential_profiles.rs`<br>(+6) | Chave do cofre local de credenciais de equipamento (64 hex). Ausente = a funcionalidade fica desligada; presente e inválida impede a subida. |
| `TARANTULA_CREDENTIAL_KEY_FILE` | pacote/imagem | `packaging/deb/server/server.env`<br>`packaging/oci/compose/compose.yaml` | Arquivo com a chave do cofre de credenciais (entrypoint). |
| `TARANTULA_DATABASE_URL` | SERVER, pacote/imagem | `Tarantula-SERVER/src/backup.rs`<br>`Tarantula-SERVER/src/doctor.rs`<br>(+7) | Login do runtime do SERVER (membro de `tarantula_runtime`, sem BYPASSRLS, sem privilégio de dono). O SERVER recusa um login com privilégio de bypass. Obrigatória. |
| `TARANTULA_DATABASE_URL_FILE` | pacote/imagem | `packaging/deb/server/server.env`<br>`packaging/oci/compose/compose.yaml`<br>(+2) | Arquivo com a URL do runtime (o entrypoint a converte em `TARANTULA_DATABASE_URL`; nunca na linha de comando). |
| `TARANTULA_DB_ACQUIRE_TIMEOUT_SECONDS` | SERVER | `Tarantula-SERVER/src/runtime_guard.rs`<br>`Tarantula-SERVER/src/scale_limits.rs` | Espera máxima por uma conexão livre do pool de runtime, em segundos (de 1 a 30, o corte de sessão do AGENT; padrão 3). Esgotada, a operação falha com erro temporário e o AGENT tenta no ciclo seguinte. Presente e inválido impede a subida. Ver `docs/operacao/escala.md`. |
| `TARANTULA_DB_APP_PASSWORD_FILE` | pacote/imagem | `packaging/oci/compose/compose.yaml`<br>`packaging/oci/compose/postgres-init.sh` | Exemplo OCI (`postgres-init.sh`): arquivo com a senha do login `tarantula_app` (runtime). |
| `TARANTULA_DB_OWNER_PASSWORD_FILE` | pacote/imagem | `packaging/oci/compose/compose.yaml`<br>`packaging/oci/compose/postgres-init.sh` | Exemplo OCI (`postgres-init.sh`): arquivo com a senha do dono do schema (`tarantula_owner`). |
| `TARANTULA_DB_POOL_MAX` | SERVER | `Tarantula-SERVER/src/scale_limits.rs` | Conexões máximas do pool de runtime do `serve` (de 1 a 262143, o limite do `max_connections` do PostgreSQL; padrão 32). Cada sessão de AGENT e cada requisição usam uma; precisa caber no `max_connections` do PostgreSQL junto com as demais conexões dele; acima do `max_connections` só falha em execução e pode ocupar vagas do console de recuperação. Presente e inválido impede a subida. Ver `docs/operacao/escala.md`. |
| `TARANTULA_DB_RECOVERY_PASSWORD_FILE` | pacote/imagem | `packaging/oci/compose/compose.yaml`<br>`packaging/oci/compose/postgres-init.sh` | Exemplo OCI (`postgres-init.sh`): arquivo com a senha do login do console (`tarantula_console`). |
| `TARANTULA_ENROLL_BIND` | SERVER, pacote/imagem | `Tarantula-SERVER/src/pki/config.rs`<br>`packaging/oci/compose/env.example` | Bind HTTPS da inscrição de AGENT (`POST /agent/v1/enroll`, modo gerenciado); padrão loopback. Listener separado do gRPC. |
| `TARANTULA_ENROLL_MAX_CONNECTIONS` | SERVER | `Tarantula-SERVER/src/scale_limits.rs` | Conexões simultâneas no listener de inscrição, no total (de 1 a 65535; padrão 256; o teto é proteção escolhida, não capacidade, DEC-015). Presente e inválido impede a subida. |
| `TARANTULA_ENROLL_MAX_CONNECTIONS_PER_ADDRESS` | SERVER | `Tarantula-SERVER/src/scale_limits.rs` | Conexões simultâneas por endereço de origem no listener de inscrição, contadas antes do handshake TLS (de 1 a 65535 e não acima de `TARANTULA_ENROLL_MAX_CONNECTIONS`; padrão 8). Presente e inválido impede a subida. |
| `TARANTULA_ENROLL_MAX_TRACKED_ADDRESSES` | SERVER | `Tarantula-SERVER/src/scale_limits.rs` | Endereços de origem acompanhados ao mesmo tempo pelo limite de inscrição (de 1 a 1000000; o teto é proteção escolhida, não capacidade). Padrão: o maior entre 4096 e `TARANTULA_ENROLL_RATE_GLOBAL`. Mapa cheio de origens ativas recusa origens novas (falha fechada). Presente e inválido impede a subida. |
| `TARANTULA_ENROLL_RATE_GLOBAL` | SERVER | `Tarantula-SERVER/src/scale_limits.rs` | Inscrições de AGENT aceitas por janela no total (de 1 a 100000; padrão 600; o teto é proteção escolhida, não capacidade, DEC-015). Acima disso a inscrição é recusada. Presente e inválido impede a subida. Ver `docs/operacao/escala.md`. |
| `TARANTULA_ENROLL_RATE_PER_ADDRESS` | SERVER | `Tarantula-SERVER/src/scale_limits.rs` | Inscrições aceitas por janela por endereço de origem do socket (de 1 a 100000 e não acima de `TARANTULA_ENROLL_RATE_GLOBAL`; padrão 10). Presente e inválido impede a subida. |
| `TARANTULA_ENROLL_RATE_WINDOW_SECONDS` | SERVER | `Tarantula-SERVER/src/scale_limits.rs` | Janela, em segundos, dos dois limites de taxa de inscrição (de 1 a 86400; padrão 60). Presente e inválido impede a subida. |
| `TARANTULA_GIT_EXPORT_ALLOWED_HOSTS` | SERVER, WEB | `Tarantula-SERVER/src/doctor.rs`<br>`Tarantula-SERVER/src/git_export.rs`<br>(+4) | Destinos que a exportação Git pode alcançar: nomes de host, `*.sufixo` ou IPv4 separados por vírgula (nunca esta máquina nem endereços de link local/metadados). Ausente = exportação fechada (DEC-037). |
| `TARANTULA_GIT_EXPORT_DIR` | SERVER, pacote/imagem | `Tarantula-SERVER/src/main.rs`<br>`packaging/deb/server/server.env`<br>(+1) | Diretório de trabalho da exportação Git (fora do pacote de backup). |
| `TARANTULA_GIT_EXPORT_INTERVAL_SECONDS` | SERVER | `Tarantula-SERVER/src/git_export.rs`<br>`Tarantula-SERVER/src/main.rs`<br>(+1) | Intervalo do ciclo de exportação, de 10 a 86400 segundos (padrão 60). Presente e inválido impede a subida. |
| `TARANTULA_HIGH_CONTRAST` | CLI | `Tarantula-SERVER/crates/cli/src/tui/text.rs`<br>`Tarantula-SERVER/crates/cli/src/tui/view.rs` | TUI: tema de alto contraste. Qualquer valor presente liga. |
| `TARANTULA_METRICS_BIND` | SERVER | `Tarantula-SERVER/src/metrics.rs` | `/metrics` (07-T7): `IP:porta` só de loopback. Vai sempre junto de `TARANTULA_METRICS_TOKEN_FILE`; uma sem a outra impede a subida; nenhuma das duas = sem `/metrics`. |
| `TARANTULA_METRICS_TOKEN_FILE` | SERVER | `Tarantula-SERVER/src/metrics.rs` | `/metrics`: arquivo do token Bearer (de 32 a 256 caracteres ASCII imprimíveis; em Unix modo 0600, senão o SERVER não sobe; lido até 1 KiB). |
| `TARANTULA_MIGRATION_DATABASE_URL` | SERVER, pacote/imagem | `Tarantula-SERVER/src/doctor.rs`<br>`Tarantula-SERVER/src/key_rotation.rs`<br>(+8) | Credencial de manutenção (dono do schema): `migrate`, `migrate status|plan`, `maintenance off`, `keys rotate`. O serviço nunca a recebe. Segredo. |
| `TARANTULA_MIGRATION_DATABASE_URL_FILE` | pacote/imagem | `packaging/deb/server/postinst`<br>`packaging/oci/compose/compose.yaml`<br>(+2) | Arquivo (0600 root:root) com a URL do dono do schema, para o entrypoint; use com `TARANTULA_SECRET_ENV=TARANTULA_MIGRATION_DATABASE_URL`. |
| `TARANTULA_NATS_CA_FILE` | SERVER | `Tarantula-SERVER/src/bus.rs`<br>`Tarantula-SERVER/src/main.rs` | NATS: CA (PEM) para `tls://`. |
| `TARANTULA_NATS_PASSWORD_FILE` | SERVER | `Tarantula-SERVER/src/bus.rs` | NATS: arquivo com a senha, com `TARANTULA_NATS_USER`. |
| `TARANTULA_NATS_TOKEN_FILE` | SERVER, pacote/imagem | `Tarantula-SERVER/src/artifact_s3.rs`<br>`Tarantula-SERVER/src/bus.rs`<br>(+3) | NATS: arquivo com o token. Exclusivo com `TARANTULA_NATS_USER`. |
| `TARANTULA_NATS_URL` | SERVER, pacote/imagem | `Tarantula-SERVER/src/bus.rs`<br>`Tarantula-SERVER/src/main.rs`<br>(+4) | NATS JetStream. `nats://` só para loopback; outro host exige `tls://`. Ausente = mensageria indisponível (o SERVER sobe, `ready` mostra `messaging`). |
| `TARANTULA_NATS_USER` | SERVER | `Tarantula-SERVER/src/bus.rs` | NATS: usuário (com `TARANTULA_NATS_PASSWORD_FILE`). Exclusivo com o token. |
| `TARANTULA_OPERATION_PACKAGE_VALIDITY_DAYS` | SERVER | `Tarantula-SERVER/src/operation_package.rs` | Validade do pacote de operação assinado, em dias, de 32 a 45 (padrão 35, DEC-114/DEC-128). O piso é a autonomia offline de 30 dias mais 2 (tolerância de relógio, DEC-036); o teto é a janela de regras de fuso do pacote. Presente e fora da faixa impede a subida; a reemissão continua em 1 dia. |
| `TARANTULA_PACKAGE_SIGNING_KEY` | SERVER, pacote/imagem | `Tarantula-SERVER/src/credential_delivery.rs`<br>`Tarantula-SERVER/src/key_rotation.rs`<br>(+5) | Chave que assina pacotes de operação e agendas para o AGENT e as autorizações de escrita e de terminal (64 hex). Ausente = protocolo efetivo menor (07-T6, piso de versão), sessão de terminal `503 terminal_unavailable` e nenhuma mudança gravável (07-T16). |
| `TARANTULA_PACKAGE_SIGNING_KEY_FILE` | pacote/imagem | `packaging/deb/server/server.env`<br>`packaging/oci/compose/compose.yaml` | Arquivo com a chave de assinatura de pacotes (entrypoint). |
| `TARANTULA_PASSWORD_BLOCKLIST_PATH` | SERVER, pacote/imagem | `Tarantula-SERVER/src/blocked_passwords.rs`<br>`Tarantula-SERVER/src/console.rs`<br>(+4) | Lista local ASSINADA de senhas bloqueadas (hashes SHA-256; o `.sig` Ed25519 fica ao lado). Obrigatória: sem ela o SERVER não sobe nem faz `bootstrap`. Vem do release. |
| `TARANTULA_PASSWORD_BLOCKLIST_PUBLIC_KEY` | SERVER, pacote/imagem | `Tarantula-SERVER/src/blocked_passwords.rs`<br>`Tarantula-SERVER/src/console.rs`<br>(+5) | Chave PÚBLICA Ed25519 (64 hex) que verifica a lista de senhas bloqueadas. Não é segredo. |
| `TARANTULA_PG_DUMP` | SERVER | `Tarantula-SERVER/src/backup.rs` | `backup`: caminho do `pg_dump` (padrão: o do PATH). |
| `TARANTULA_PG_RESTORE` | SERVER | `Tarantula-SERVER/src/backup.rs` | `backup`: caminho do `pg_restore` (padrão: o do PATH). |
| `TARANTULA_PKI_DIR` | SERVER, pacote/imagem | `Tarantula-SERVER/crates/winsvc/src/acl.rs`<br>`Tarantula-SERVER/src/key_rotation.rs`<br>(+4) | Modo `managed`: diretório da PKI gerenciada (intermediária cifrada). Exige `TARANTULA_PKI_KEY`; não combina com `TARANTULA_AGENT_CLIENT_CA`. |
| `TARANTULA_PKI_KEY` | SERVER, pacote/imagem | `Tarantula-SERVER/src/bootstrap.rs`<br>`Tarantula-SERVER/src/key_rotation.rs`<br>(+9) | Chave que cifra a intermediária da PKI gerenciada (64 hex, distinta das demais). |
| `TARANTULA_PKI_KEY_FILE` | pacote/imagem | `packaging/deb/server/server.env`<br>`packaging/oci/compose/env.example`<br>(+1) | Arquivo com a chave da PKI (entrypoint). |
| `TARANTULA_PKI_LEAF_DAYS` | SERVER | `Tarantula-SERVER/src/pki/config.rs` | Validade da folha do AGENT em dias, de 1 a 398 (padrão do desenho: 180, P-21). |
| `TARANTULA_PKI_RENEWAL_WINDOW_DAYS` | SERVER | `Tarantula-SERVER/src/pki/config.rs` | Janela de renovação da folha em dias (padrão 60 ou metade da validade); precisa ser menor que `TARANTULA_PKI_LEAF_DAYS`, senão a subida falha. |
| `TARANTULA_PROFILE` | CLI | `Tarantula-SERVER/crates/cli/src/app.rs` | CLI: perfil a usar quando `--profile` não é dado. |
| `TARANTULA_PUBLIC_URL` | SERVER, pacote/imagem | `Tarantula-SERVER/src/main.rs`<br>`packaging/deb/server/server.env`<br>(+3) | URL pública (do proxy TLS), só para montar os links das notificações. NÃO valida o `Origin` do terminal: este vem da URL pública da INSTÂNCIA gravada no banco (`tarantula instance set --set public_url=...` ou WEB, Configurações > Geral); sem ela o terminal responde `403 origin_not_allowed`. |
| `TARANTULA_PURGE_DATA` | pacote/imagem | `packaging/deb/agent/postrm`<br>`packaging/deb/server/postinst`<br>(+2) | `dpkg --purge`: com valor `yes`, apaga também estado, segredos e usuário (IRREVERSÍVEL). Sem ela o `postrm` mantém tudo. |
| `TARANTULA_RECORDING_KEY` | SERVER, pacote/imagem | `Tarantula-SERVER/src/key_rotation.rs`<br>`Tarantula-SERVER/src/main.rs`<br>(+5) | Chave da gravação cifrada da SAÍDA do terminal (64 hex). Ausente = sem gravação. |
| `TARANTULA_RECORDING_KEY_FILE` | pacote/imagem | `packaging/deb/server/server.env`<br>`packaging/oci/compose/compose.yaml` | Arquivo com a chave de gravação do terminal (entrypoint). |
| `TARANTULA_RECOVERY_DATABASE_URL` | SERVER, pacote/imagem | `Tarantula-SERVER/src/main.rs`<br>`Tarantula-SERVER/src/models.rs`<br>(+8) | Login do console (`tarantula_console`, membro de `tarantula_recovery`): `recover-with-material`, `rotate-recovery-material`, `user set-mfa`, `backup reconcile`, `models publish|attach-evidence|set-maturity|apply-maturity`. O SERVER recusa login privilegiado aqui. Segredo. |
| `TARANTULA_RESTORE_DATABASE_URL` | SERVER | `Tarantula-SERVER/src/backup.rs` | `backup restore`: URL de um papel privilegiado em banco VAZIO. Segredo. |
| `TARANTULA_RETENTION_INTERVAL_SECONDS` | SERVER | `Tarantula-SERVER/src/retention.rs` | Intervalo do ciclo de retenção central, de 60 a 604800 segundos (padrão 3600). Presente e inválido impede a subida. |
| `TARANTULA_SECRET_ENV` | pacote/imagem | `packaging/common/entrypoint.sh`<br>`packaging/deb/server/tarantula-server.service`<br>(+4) | Entrypoint dos pacotes: lista, separada por espaço, dos nomes `NOME` que serão lidos de `NOME_FILE`. Nome fora de `[A-Z0-9_]` ou arquivo ausente/vazio = saída 64. |
| `TARANTULA_SERVER` | CLI | `Tarantula-SERVER/crates/cli/src/app.rs` | CLI: URL do SERVER (`https://`, ou `http://` só em loopback) quando `--server` não é dado. |
| `TARANTULA_SERVER_BIND` | SERVER, pacote/imagem | `Tarantula-SERVER/src/collections_cli.rs`<br>`Tarantula-SERVER/src/main.rs`<br>(+6) | Endereço do REST/OpenAPI do SERVER. SÓ loopback (padrão 127.0.0.1:8080); exponha por proxy TLS. É também o padrão de `collections resolve --server`. |
| `TARANTULA_SERVER_SLOW_TIMEOUT` | WEB | `Tarantula-WEB/app/Services/ServerApi.php`<br>`Tarantula-WEB/config/services.php` | WEB: prazo em segundos das chamadas lentas ao SERVER (login, criar conta, trocar senha/TOTP). |
| `TARANTULA_SERVER_TIMEOUT` | WEB | `Tarantula-WEB/config/services.php` | WEB: prazo em segundos das chamadas comuns ao SERVER. |
| `TARANTULA_SERVER_URL` | WEB, pacote/imagem | `Tarantula-WEB/config/services.php`<br>`packaging/deb/web/web.env`<br>(+4) | WEB: URL do SERVER (REST em loopback do mesmo host). |
| `TARANTULA_SMTP_ALLOW_PRIVATE` | SERVER | `Tarantula-SERVER/src/notifications.rs` | SMTP: `true` quando o relé está em rede privada (padrão false). Outro valor impede a subida. |
| `TARANTULA_SMTP_FROM` | SERVER | `Tarantula-SERVER/src/notifications.rs` | SMTP: remetente (obrigatório com `TARANTULA_SMTP_HOST`), por exemplo `tarantula@example.org`. |
| `TARANTULA_SMTP_HOST` | SERVER | `Tarantula-SERVER/src/notifications.rs` | SMTP: relé de notificações por e-mail. Ausente = e-mail desligado (`smtp_not_configured`). |
| `TARANTULA_SMTP_PASSWORD` | SERVER, pacote/imagem | `Tarantula-SERVER/src/notifications.rs`<br>`packaging/deb/server/tarantula-server.service`<br>(+1) | SMTP: senha (com `TARANTULA_SMTP_USERNAME`; os dois ou nenhum). Segredo. |
| `TARANTULA_SMTP_PORT` | SERVER | `Tarantula-SERVER/src/notifications.rs` | SMTP: porta do relé. |
| `TARANTULA_SMTP_TLS` | SERVER | `Tarantula-SERVER/src/notifications.rs` | SMTP: `starttls` (padrão) ou `implicit`; não existe modo sem TLS. |
| `TARANTULA_SMTP_USERNAME` | SERVER | `Tarantula-SERVER/src/notifications.rs` | SMTP: usuário (com `TARANTULA_SMTP_PASSWORD`). |
| `TARANTULA_TOKEN_FILE` | CLI | `Tarantula-SERVER/crates/cli/src/app.rs` | CLI: caminho (não o segredo) de um arquivo com o token; Unix recusa modo com bits de grupo/outros. Não existe variável com o token, a senha nem o TOTP. |
| `TARANTULA_TOTP_KEY` | SERVER, pacote/imagem | `Tarantula-SERVER/src/bootstrap.rs`<br>`Tarantula-SERVER/src/key_rotation.rs`<br>(+5) | Chave que cifra os segredos TOTP (64 hex). Obrigatória; as chaves da instalação precisam ser diferentes entre si. |
| `TARANTULA_TOTP_KEY_FILE` | pacote/imagem | `packaging/deb/server/server.env`<br>`packaging/oci/compose/compose.yaml`<br>(+2) | Arquivo com a chave TOTP (entrypoint). |
| `TARANTULA_TRUSTED_PROXIES` | pacote/imagem | `packaging/oci/compose/compose.yaml`<br>`packaging/oci/compose/env.example` | Exemplo OCI: IP/CIDR do proxy TLS repassado à WEB como `TRUSTED_PROXIES`. Sem ele o limite de login por IP vira global e não há HSTS. |
<!-- gerado:variaveis:fim -->

### Validar a configuração: `config check` e `doctor`

`tarantula-server config check [--json]` valida o ambiente **sem imprimir valores** e sai 0, ou com código diferente de 0 se houver regra violada. Regras que ele avalia hoje (identificadores literais do binário de 13/11/2026): `database_url`, `recovery_database_url`, `migration_database_url`, `totp_key`, `credential_key`, `package_signing_key`, `recording_key`, `password_blocklist`, `server_bind`, `messaging_nats`, `notifications_smtp` e `agent_tls`. Ele **não** conhece `TARANTULA_METRICS_*` (`serve` recusa a configuração errada do `/metrics`, o `config check` não a valida).

`tarantula-server doctor [--json] [--offline]` diagnostica a instalação: versão do binário, configuração, conexão e migrações do banco, defasagem de relógio contra o banco, diretório e espaço de artefatos, S3, cofre de credenciais, TLS de AGENTs, chave de pacotes, NATS, SMTP e exportação Git; `--offline` pula o que exige rede ou banco. Termina com uma linha de prontidão por área (`administration`, `agents`, `credentials`, `messaging`, `artifacts`, `notifications_email`, `git_export`, `remote_password_check`). Cada verificação é `ok`, `fail`, `warn`, `skipped` ou `disabled` e só traz códigos fixos, nunca valores.

O cliente tem o seu próprio diagnóstico, `tarantula doctor` (URL, TLS, relógio contra o cabeçalho `Date`, versão da API e credencial): não os confunda. **No host com o pacote `tarantula-server`**, `tarantula doctor` (como `status` e `version`) é o do **comando de operação** ([comando-tarantula.md](comando-tarantula.md#onde-fica-e-o-que-é-leia-há-dois-comandos-chamados-tarantula)); o do cliente é `tarantula cli doctor`.

## Logs

- **SERVER**: stderr, coletado pelo journald (`journalctl -u tarantula-server`); **nada grava arquivo de log**. Uma linha JSON por requisição da API (a saúde `/healthz/*` conta nas métricas mas não vai ao log) com campos fixos: `ts_ms`, `level` (`error` a partir de 5xx), `event` = `http_request`, `request_id`, `method`, `route`, `status`, `duration_ms`. `route` é o **modelo** da rota (`/api/v1/organizations/{organization_id}/assets`) ou `unmatched`; **caminho, consulta, cabeçalhos e corpo nunca entram**. O `request_id` é o `X-Request-Id` de entrada se for um único valor `[A-Za-z0-9._-]` de 8 a 64 caracteres; senão um ID novo de 32 hexadecimais; a resposta devolve o ID. As mensagens de subida e parada ainda são texto livre. Limite: **a WEB ainda não envia `X-Request-Id`**, então o log da WEB e o do SERVER não se juntam; SERVER para AGENT não há campo de correlação (use `job_id` e a tentativa). Fonte: `docs/arquitetura/ond07/07-T7-observabilidade.md`.
- **AGENT**: stderr, uma linha JSON por evento (`ts_ms`, `level`, `event` e campos tipados). Eventos de operação: `agent_started`, `sync_completed`, `sync_unavailable` (uma vez por transição), `sync_restored`, `organization_service_stopped`, `stop_signal_received`, `shutdown_started`, `shutdown_complete`, `config_invalid`, `config_valid`, `agent_failed`, `init_complete`, `init_failed`; do disco: `storage_paused`, `storage_resumed`, `storage_reserve_released`, `storage_purged`, `storage_purge_failed`. Nunca registra chave, token, conteúdo de evento nem texto de erro de biblioteca. **Não há rotação nem arquivo de log**: o gerenciador de serviço (journald) coleta.
- **WEB**: o canal de log do Laravel é `single` com nível `warning` no pacote (`storage/logs` dentro de `/var/lib/tarantula-web`).
- **nginx da WEB**: o log de acesso do pacote registra `$uri` (sem a query string); o seu proxy TLS tem de fazer o mesmo (veja [instalacao.md](instalacao.md#proxy-tls-da-web)).

## Saúde e `/metrics`

- `GET /healthz/live` e `GET /healthz/ready` no REST do SERVER (loopback). `ready` mostra o estado dos componentes (`messaging: ok`, `degraded`, `unavailable`) e acrescenta `"maintenance": true` enquanto o modo manutenção está ligado (para um balanceador drenar). A WEB tem `/up`, que responde **500** se `APP_URL` não for `https://` em produção ou se `APP_KEY` estiver vazia (falha fechada).
- **`/metrics`** (07-T7) é um **listener próprio** do SERVER, não uma rota da API: **não existe** sem `TARANTULA_METRICS_BIND` (`IP:porta`, só loopback) **e** `TARANTULA_METRICS_TOKEN_FILE`. Uma sem a outra, bind fora do loopback, arquivo ausente ou token fora de 32 a 256 caracteres ASCII imprimíveis: **o SERVER não sobe**. Em Unix o arquivo do token com qualquer permissão de grupo ou outros (`0o077`) impede a subida: use `0600`. Credencial: `Authorization: Bearer <token>`; sem token ou errado: `401` sem corpo, contado em `tarantula_metrics_scrape_denied_total`. O token do `/metrics` não abre a API e nenhum token da API abre o `/metrics`. Para um coletor remoto, passe pelo proxy TLS ou por um agente local (o token em claro não deve sair do loopback).
- **Baixa cardinalidade por construção**: todo rótulo vem de lista fechada (`method`, `class`, `le`, `status`, `version`); **nunca** ativo, usuário, organização, AGENT, caminho ou token. Famílias: `tarantula_build_info`, `tarantula_process_uptime_seconds`, `tarantula_http_requests_total`, `tarantula_http_requests_in_flight`, `tarantula_http_request_duration_seconds`, `tarantula_messaging_status`, `tarantula_maintenance_mode`, `tarantula_metrics_scrape_denied_total`. **Não há métricas por domínio** (fila do outbox, trabalhos por estado, AGENTs conectados, espaço, spool): acompanhe pelo `doctor`, pela API e pelo `status-agents`. **Não provado**: leitura por um Prometheus real atrás de proxy TLS (só o formato foi conferido por teste).

## Diagnóstico do AGENT

`tarantula-agent diag --config <arquivo.toml> --out <arquivo.json>` gera um relatório local, **sem rede, sem abrir o spool nem a chave mestre e sem a trava de instância** (roda com o serviço no ar). Esquema `tarantula.agent.diag/v1`, lista fechada de números, booleanos e códigos fixos: `build` (versão, `protocol_minor_max` do binário, SO), `config` (`valid` e `detail_code`: `ok`, `file_rejected`, `syntax_error`, `invalid_value`), `settings` (nº de organizações, intervalos, esquema do SERVER, limiares de disco) e `state_dir` (existe, bytes totais e livres, identidade e reserva presentes, nº de armazenamentos por organização, nº de arquivos e bytes, `truncated`). **Fora do pacote, por definição:** identificadores do AGENT e das organizações, nome da máquina, endereço do SERVER, qualquer caminho, chave, token, certificado, conteúdo de evento e texto de erro. O arquivo nasce num temporário (`0600` em Unix) e só então é renomeado; **um destino que já existe nunca é sobrescrito**. Saída `0` gravado; `3` gravado com configuração inválida; `1` não gravou; `2` uso.

Códigos de saída do AGENT (`run`, `check`, `init`): `0` ok; `1` falha interna; `2` uso; `3` configuração inválida; `4` identidade ou segredo mestre ausente, `state_dir` ou `agent.lock` inutilizável; `5` store de organização não abre; `6` certificado raiz do SERVER inutilizável; `7` fonte de tempo inválida; `8` outra instância já usa o `state_dir`; `9` a `13` só `enroll`. Fonte: `docs/desenvolvimento/agent-servico.md`.

O estado do disco (pausa por espaço baixo, reserva, retomada) sai nos logs `storage_*`; ainda **não há** comando `status` nem campo de armazenamento no heartbeat. Veja [runbooks.md](runbooks.md#disco-cheio-no-agent).

## Modo manutenção e piso de versão do AGENT (07-T6)

O modo manutenção bloqueia a **escrita** da API administrativa durante um upgrade. Só o **Administrador global** o lê e muda (`GET`/`PATCH /api/v1/maintenance`, fechada a token de serviço):

```bash
tarantula maintenance get
tarantula maintenance set --if-match 3 --set enabled=true --set confirmation=LIGAR
tarantula maintenance set --if-match 4 --set enabled=false --set confirmation=DESLIGAR
```

(A revisão de `--if-match` vem de `maintenance get`; **não existe `--enabled`**. Também aceita `retry_after_seconds` e `min_agent_protocol_minor`. Toda mudança exige a **prova da pessoa**, pedida no terminal em prompt mascarado: o código TOTP novo, ou a senha atual se o segundo fator da conta está desligado (DEC-139); ligar ou desligar exige ainda `--set confirmation=LIGAR|DESLIGAR`. Sem TTY o comando não roda (código 11). A tela Configurações > Manutenção da WEB liga e desliga com a mesma prova; a nova tentativa e o piso do AGENT mudam só pela CLI.)

Ligado, **toda requisição que não é leitura** (`GET`, `HEAD`, `OPTIONS`) recebe `503` `application/problem+json` com `code = "maintenance"`, `Retry-After` e **nada é escrito**, com qualquer credencial, inclusive nenhuma. **Passam só três**: `PATCH /api/v1/maintenance`, `POST /api/v1/auth/login` e `POST /api/v1/auth/logout`. Leituras e `/healthz/*` continuam. A inscrição de AGENT também recebe `503` (o convite não é consumido).

O que o modo **não** faz (declarado): **não cancela trabalho já aceito** (o que o SERVER aceitou com recibo durável segue com a autorização e a validade originais, DEC-071); **não bloqueia a ingestão gRPC** (os AGENTs continuam enviando; DEC-014 e DEC-025); **não derruba sessões de AGENT já abertas**; leituras com efeito (renovação de sessão) passam por serem `GET`. Quem precisa de silêncio total para um backup consistente **para o SERVER** (veja o roteiro), não conta com o portão. **A subida não reabre a escrita**: um reinício no meio do upgrade volta em manutenção; se o estado não puder ser lido, o SERVER **não sobe**.

**Saída de emergência.** Um Administrador global que precisa trocar a senha, ou está em recuperação, não desliga a manutenção pela API (`POST /auth/password` continua bloqueado, de propósito). No host do SERVER:

```bash
tarantula-server maintenance off
```

Usa a credencial do dono do schema (`TARANTULA_MIGRATION_DATABASE_URL`, a mesma do `migrate`), **só desliga** (já desligada: nada muda), incrementa a revisão, audita `maintenance.disabled` com ator `console` e não muda o piso nem o prazo. Saída `0` desligada ou já desligada; `2` uso; `1` sem credencial, sem conexão ou sem a rotina (código fixo em stderr, nunca a URL). Um SERVER em execução relê o estado do banco a cada 5 s.

**Piso de versão do AGENT** (`min_agent_protocol_minor`): vale sobre a versão menor **negociada** na sessão gRPC e só na **abertura** da sessão. Abaixo do piso a sessão não abre (`SESSION_ERROR_PROTOCOL_VERSION`, final, não retentável) e o AGENT recusado **continua coletando e guardando localmente** (DEC-014); só não sincroniza até ser atualizado. O teto do piso é o minor **efetivo** deste SERVER (o `GET` o mostra em `server_protocol_minor`): sem `TARANTULA_PACKAGE_SIGNING_KEY` é menor que o do binário, e um piso acima dele é recusado (`400 above_server_protocol`). **Suba o piso só depois de atualizar os AGENTs**; ao rebaixar o SERVER, baixe o piso antes (senão todos os AGENTs são recusados de forma visível). A tela WEB (Configurações > Manutenção) liga e desliga o modo; o piso e a nova tentativa mudam só por CLI, TUI e API.

## Upgrade

Versões: **SemVer, 0.x até o aceite G5; 1.0.0 só depois** (DEC-133, P-72). Hoje `0.1.0` nos pacotes e nas imagens, sem assinatura. Migração aplicada é imutável; não há "voltar" de migração.

Roteiro (**corrigido**: o backup vem **depois** de ligar a manutenção e de **parar o SERVER**, porque o portão não bloqueia a ingestão gRPC e só o SERVER parado dá um backup sem ingestão nova; os AGENTs preservam o que não foi confirmado e sincronizam quando o SERVER volta):

1. **`migrate plan`** com o binário **novo** (só leitura; confira o veredito: `up_to_date`, `upgrade_pending`, `schema_ahead`, `blocked`, `unknown`).
2. **Ligar a manutenção**: `tarantula maintenance set --if-match <revisão> --set enabled=true --set confirmation=LIGAR` (ou a tela Configurações > Manutenção).
3. Esperar o trabalho em curso terminar.
4. **Parar o SERVER**: `systemctl stop tarantula-server`.
5. **Backup coordenado**, com o SERVER parado ([backup-restauracao.md](backup-restauracao.md)).
6. **`migrate`** (credencial de manutenção, em arquivo; [instalacao.md](instalacao.md#server-por-deb-ubuntu-2404-e-2604)).
7. **Iniciar o binário novo** (`systemctl start tarantula-server`): sobe **em manutenção**, o estado vem do banco.
8. Conferir `tarantula-server doctor` e `/healthz/ready`.
9. **Desligar a manutenção** (`... --set enabled=false`, ou `tarantula-server maintenance off` se a sessão do administrador não passa).

Rollback: `migrate plan` com o binário antigo contra o banco já migrado responde `schema_ahead` e `rollback_compatible: false`. **`rollback_compatible` quer dizer "este binário é compatível com o esquema do banco", não "voltar é seguro"**: com o esquema à frente, a volta é **restaurar o backup**, nunca iniciar o binário antigo. **O AGENT volta sozinho** depois do upgrade do pacote (religado se estava ativo) e sincroniza o que guardou.

**Não executado de ponta a ponta**: este roteiro foi provado em partes (portão, plano, piso de versão com AGENT e SERVER reais); backup, parada, migração e subida do binário novo **não foram executados em sequência** num upgrade real, e o `schema_ahead` real exige dois binários (homologação por combinação, 07-T9, não feita). Upgrade com migração nova por `.deb` também não foi provado (só há uma versão de esquema nos pacotes).

## Terminal remoto

**Estado real (13/11/2026): o transporte do terminal remoto está compilado e provado no arame e no navegador, mas as duas pontas reais nunca foram ligadas juntas.** A rota `GET /api/v1/terminal/ws` (WebSocket) é compilada **sempre** (DEC-135 (1); a feature `terminal-ws` deixou de existir) e o SERVER liga o terminal e o assinador de escrita na subida (`TARANTULA_PACKAGE_SIGNING_KEY` ausente = o pedido de sessão responde `503 terminal_unavailable`). Provado: **no arame, em loopback**, contra o SERVER Rust real com um AGENT falso (`tests/terminal_ws_e2e.rs`, 8 testes [fonte: docs/arquitetura/ond07/07-T17-terminal-websocket.md "8 testes"]), e **no navegador** (Playwright com Edge, xterm.js real, CSP real e um proxy reverso de mesma origem) contra um SERVER **falso** que fala o protocolo. **Nunca ligados juntos:** SERVER real + WEB real (login e TOTP) + navegador + AGENT real + persona ou equipamento; e o nginx de referência passou só em `nginx -t` (sintaxe), sem tráfego, sem o proxy TLS do operador na frente. Até essa prova, não trate o terminal como validado em produção, e `docs/STATUS-IMPLEMENTACAO.md` registra o que falta. O terminal remoto é **só pela WEB na v1** (DEC-132) e **SOMENTE LEITURA** (DEC-137): o modo `write` responde `422 terminal_mode_unsupported` em toda camada; escrita em equipamento só pela mudança (prévia, grant, confirmação, autorização assinada). A CLI cria, lista, lê e fecha sessões e baixa a gravação, mas não abre terminal interativo; o PHP só repassa o pedido do ticket e **nunca** vê o WebSocket.

O desenho: sessão **online**, sem fila e sem retomada; só **leitura**; ticket de uso único (expira em 60 s sem uso) enviado no **primeiro quadro** (nunca na URL); autorização recalculada a cada 10 s (provisório); `Origin` validado contra a **URL pública da instância gravada no banco** (`instance_settings.public_url`, a que a WEB mostra em Configurações > Geral e a CLI em `tarantula instance get`), **não** contra `TARANTULA_PUBLIC_URL` (esta só monta os links das notificações): URL pública não configurada = recusa tudo (`403 origin_not_allowed`), e a mudança vale em até 30 s (cache); sem compressão e sem extensões; quadros de 8 KiB e mensagens de 16 KiB [fonte: docs/arquitetura/ond05/05-T7-terminal-server.md "max_message_size **16 KiB**"]; teto global de WebSockets não autenticados; token de conta de serviço nunca abre terminal. Gravação da **saída** cifrada só com `TARANTULA_RECORDING_KEY`. Operação exige grant `terminal.open` com escopo e validade para todos os papéis (DEC-126 #4). Fonte: `docs/arquitetura/ond05/05-T7-terminal-server.md` e `docs/arquitetura/ond07/07-T17-terminal-websocket.md`.

**Proxy reverso (obrigatório para o terminal funcionar).** O navegador fala com o **mesmo host e porta TLS** da WEB; o nginx da WEB encaminha **somente** `/api/v1/terminal/ws` ao SERVER (`127.0.0.1:8080`, só loopback) com `Upgrade`/`Connection`, e tudo o mais é da WEB. O bloco já está em `packaging/oci/web/nginx.conf` e em `packaging/deb/web/tarantula-web.nginx` (sem `access_log` com a URL completa; o ticket não está na URL). **O proxy TLS do operador na frente também tem de repassar `Upgrade` e `Connection` e NÃO pode reescrever o `Origin`** nem os cabeçalhos do aperto; um `Origin` diferente da URL pública da instância é recusado. **Passo da primeira subida:** configure a URL pública da instância com o **mesmo** esquema, host e porta que o navegador mostra na barra de endereço (`https://tarantula.empresa.local`; porta padrão pode ser omitida) pela WEB (Configurações > Geral > URL pública) ou pela CLI, como Administrador global: `tarantula instance get` e depois `tarantula instance set --if-match <revisão> --set public_url=https://tarantula.empresa.local`. Sem isso o terminal responde `403 origin_not_allowed`. **Não provado:** o proxy nginx com tráfego real (só `nginx -t`) e o encadeamento com o proxy TLS do operador.

## Busca global

`GET /api/v1/search` (`tarantula search`): ativos, organizações e usuários que o chamador **já pode ler**, com isolamento por organização (DEC-134 P-07). `q` de 2 a 64 caracteres; `organization_id` obrigatório para quem não é Administrador global; `type` opcional; cursor opaco. Nunca pesquisa nem devolve e-mail, credenciais, segredos, `custom_fields`, número de série nem conteúdo de coleta. Substring sem distinção de maiúsculas e **sem dobra de acentos**; **não há índice** (a varredura é sequencial dentro do escopo). Limites provisórios, sem medição de carga: 3 s por consulta no SERVER (`503 search_timeout` com `Retry-After`) e 30 consultas por minuto por sessão na WEB (`429`, mostrado como "ocupado").

**O termo vai na query string (`?q=`).** A aplicação não grava o texto (a auditoria só leva a contagem), mas **nenhum log de acesso na frente da WEB pode registrar a query string**: o texto pode ter sido colado de um segredo. Configure o proxy TLS como em [instalacao.md](instalacao.md#proxy-tls-da-web).
