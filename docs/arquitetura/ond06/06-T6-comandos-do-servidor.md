> Parte do [CONTRATO-CLI](../CONTRATO-CLI.md) (índice, matriz de permissões, regras transversais, arquivos compartilhados e perguntas abertas). Um arquivo por tarefa: trilhas paralelas editam arquivos diferentes. **Implementado (06-T6, 11/11/2026; ver "Implementação" ao fim). Revisão do Sênior (sanitização, sem segredo): ainda não feita.**

## Comandos do próprio SERVER: `doctor`, `config check`, `migrate status` (06-T6)

Fontes: roadmap 3.6 (06-T6: `doctor` sanitizado com versão, dependências, persistência, espaço, certificados, relógio/NTS, migrações e *readiness* por capacidade; saída sem segredo; sem conexão a ativos), ARQUITETURA ("Readiness é específica por capacidade: falha no volume local pode bloquear backup sem impedir alteração de usuário disponível no banco; ausência de S3 não bloqueia a configuração padrão"; "tarefas locais de serviço não ganham implicitamente acesso administrativo"), DEC-015/025/026/036/046–050, `src/main.rs` (`serve`, `migrate`, `MIGRATOR`, mensagens de capacidade desligada, leitura de `TARANTULA_*`), `src/runtime_guard.rs` (invariante do login de banco), `src/bootstrap.rs` (`load_*_key`, `credential_key_is_independent`), `src/pki/config.rs` e `pki/cli.rs` (`status`), `src/http.rs` (`/healthz/live`, `/healthz/ready`). Código novo: `Tarantula-SERVER/src/doctor.rs`, `Tarantula-SERVER/src/server_config.rs`, `tests/doctor.rs`; o despacho em `src/main.rs` é do Integrador (arquivo compartilhado). Dependências: **nenhuma crate nova**; espaço em disco usa `libc` (Unix) e `windows-sys` (Windows), **já no lockfile pelo AGENT** (entram como dependências diretas da crate do SERVER com as mesmas versões fixadas; isso é nota do relatório P-01, não crate nova).

### Princípios

- **Local e só de leitura.** Os três comandos rodam **na máquina do SERVER**, sob o mesmo ambiente do serviço, e **não** autenticam na API nem têm poder administrativo: não são a CLI `tarantula` (que fala com a API). Não escrevem arquivo, não aplicam migração, não alteram banco, não criam diretório; a conexão ao banco é `READ ONLY`.
- **Sem conexão a ativos.** Só se conectam ao **PostgreSQL** e ao **NATS configurados** (infraestrutura do próprio SERVER), com tempo-limite de 5 s por destino (**PROVISÓRIO**). Nunca a equipamento, AGENT, relé SMTP, host Git, serviço de senha comprometida ou S3: desses só se confere a **configuração** (presença/coerência), sem rede. Teste com armadilha (abaixo).
- **Saída sanitizada por construção:** só campos de uma lista fechada — `id` da verificação, `status`, `detail_code` de um **vocabulário fixo**, inteiros (dias, bytes, milissegundos, contagens) e booleanos. **Nenhum texto livre** vindo de ambiente, SO, banco, rede ou erro de biblioteca (um erro do `sqlx` pode trazer o endereço do banco; `PgPool` não se imprime). Nunca valor, prefixo nem hash de chave/URL/senha; o texto humano é frase fixa em português ligada ao `detail_code`.
- **Falha fechada:** configuração ausente ou inválida de capacidade obrigatória é `fail`, não "provavelmente ok"; capacidade **opcional** não configurada é `disabled` (não é erro: a OpenAPI/README já tratam credenciais, mensageria e pacotes assinados como desligáveis).
- **Um só analisador de configuração:** a leitura de `TARANTULA_*` hoje espalhada por `serve()` vira `server_config` (função pura sobre um mapa de variáveis, no padrão de `pki::config::resolve_agent_tls(|nome| env::var(nome).ok())`) que `serve`, `config check` e `doctor` **chamam**; nenhuma regra é reescrita para o diagnóstico (mesmo "o que `serve` recusaria, `config check` recusa").

### Comandos

```
tarantula-server doctor        [--json] [--offline]
tarantula-server config check  [--json]
tarantula-server migrate status [--json]
```

`migrate` **sem argumento continua aplicando as migrações** (comportamento atual de `main.rs`); a mudança acrescenta o único subcomando `status` e passa a **recusar qualquer outro argumento com código 2** — hoje `tarantula-server migrate qualquercoisa` aplicaria as migrações (o argumento é ignorado), e um erro de digitação em `status` não pode virar mutação.

**Códigos de saída (do binário do SERVER; **PROVISÓRIO**, distintos dos da CLI):** `0` tudo `ok`/`disabled`/`skipped`; `3` ao menos um `warn` e nenhum `fail`; `4` ao menos um `fail`; `2` uso inválido; `1` erro interno ao executar o comando.

### `config check` (offline, sem conexão)

Valida o que `serve` exigiria, **sem abrir conexão e sem ler segredo para a saída**: presença e forma das variáveis obrigatórias e das opcionais coerentes entre si (`TARANTULA_DATABASE_URL`, `TARANTULA_RECOVERY_DATABASE_URL`, `TARANTULA_MIGRATION_DATABASE_URL` só para os comandos que as usam); chaves (`TOTP`, `CREDENTIAL`, `ARTIFACT`, `PKI`, `PACKAGE_SIGNING`) com 64 hexadecimais e **independentes entre si** (reuso de `credential_key_is_independent` e das comparações de `main.rs`); `TARANTULA_SERVER_BIND` **de loopback** (regra de `serve`: exposição só por proxy TLS); PKI sem os dois modos ao mesmo tempo e `PKI_DIR`+`PKI_KEY` juntos; coerência de NATS (usuário/segredo/CA como `serve` os lê: segredo só por arquivo), SMTP, `GIT_EXPORT`, `PUBLIC_URL`. Saída: lista de regras com `rule_id`, `ok|fail` e `detail_code` (`missing`, `bad_format`, `not_independent`, `not_loopback`, `conflict`, …); **nunca o valor**. Mesmas fixtures para `serve` e `config check`: o teste confirma que as duas respostas coincidem.

### `migrate status` (somente leitura)

Usa `TARANTULA_MIGRATION_DATABASE_URL` (credencial de manutenção), `SET TRANSACTION READ ONLY`, lê `_sqlx_migrations` e compara com o `MIGRATOR` embutido: `applied`, `pending` (versão e descrição **da lista embutida**, texto de repositório, não do banco), `checksum_mismatch`, `missing_in_binary` (aplicada no banco e ausente do binário: binário mais antigo que o banco), `dirty`. `0` em dia; `3` com pendentes; `4` com divergência de *checksum*, ausente no binário, `dirty` ou banco inalcançável. Nunca aplica, nunca corrige. O `MIGRATOR` (`static` de `main.rs`) é passado como argumento por `main.rs`; `doctor.rs` não o redefine.

### `doctor` — catálogo de verificações

Cada linha vira um item `{id, capability, status, detail_code, métricas}` no esquema `tarantula.server.doctor/v1` (a mesma forma que `tarantula doctor` do cliente usa para `checks`, [T4](06-T4-cli.md)); `status` ∈ `ok` | `warn` | `fail` | `disabled` | `skipped`. Limiares marcados **PROVISÓRIO** (DEC-015: não são capacidade medida).

| `id` | Capacidade | Verifica | `warn` / `fail` |
|---|---|---|---|
| `build.version` | — | versão do pacote (`CARGO_PKG_VERSION`), versão da API (`v1`), SO e arquitetura | sempre `ok` |
| `config.valid` | administração | executa `config check` (offline) | `fail` se alguma regra falha |
| `database.connect` | administração | conecta com o login de *runtime* **pela mesma função do `serve`** (`runtime_guard::connect_runtime`, que já recusa login com superusuário, `BYPASSRLS`, `CREATEROLE`, replicação, papel de arquivo ou de membro do perfil de recuperação) | `fail`: `connection_failed`, `role_privileged`, `role_peer_member` |
| `database.migrations` | administração | como `migrate status`; só roda se `TARANTULA_MIGRATION_DATABASE_URL` existe | `skipped(not_configured)`; `warn(pending)`; `fail(checksum_mismatch\|missing_in_binary\|dirty)` |
| `database.clock_skew` | administração | diferença entre o relógio do processo e `clock_timestamp()` do banco | `warn` > 2 s; `fail` > 30 s (**PROVISÓRIO**; validade e idade são medidas pelo instante central, DEC-036) |
| `time.nts` | — | **`skipped(not_applicable)`**: a referência NTS é do AGENT (DEC-036; o SERVER não tem fonte NTS própria, conferido em `src/` em 11/11/2026); o doctor **não** inventa uma | — |
| `artifacts.dir` | artefatos | `TARANTULA_ARTIFACT_DIR` (padrão `data/artifacts`) existe, é diretório e tem permissão pelo SO (**metadados, sem escrever**) | `fail`: `missing`, `not_directory`, `not_accessible` |
| `artifacts.space` | artefatos | bytes livres e percentual do volume (`statvfs`/`GetDiskFreeSpaceExW`) | `warn` < 10 % ou < 5 GiB; `fail` < 1 GiB (**PROVISÓRIO**) |
| `credentials.vault` | credenciais | chave configurada e a **registrada** na instalação confere (a mesma verificação de `serve`) | `disabled(not_configured)`; `fail(key_mismatch)` |
| `agents.tls` | agentes | modo PKI (`managed`/`external`/`disabled`); validade do certificado do SERVER e da CA (`pki::status`, dias restantes, sem imprimir *hash*) | `warn` dentro da janela de renovação; `fail` vencido |
| `package.signing` | agentes | chave de assinatura de pacote configurada e independente | `disabled(not_configured)` (pacotes sem assinatura) |
| `messaging.nats` | mensageria | se configurado, conecta ao NATS (TLS/credencial por arquivo, sem imprimir) e confere o *stream*; senão não conecta | `disabled`; `warn(unreachable\|stream_full)` (o SERVER segue pronto sem broker, DEC-071) |
| `notifications.smtp` | notificações | **só configuração** do relé e dos destinos (P-43); não conecta | `disabled`; `fail(bad_format)` |
| `git_export.config` | exportação Git | diretório de trabalho e `ALLOWED_HOSTS` bem formados (sem rede) | `disabled`; `fail(bad_format)` |
| `remote_password_check.config` | senha comprometida | configuração do cliente remoto presente e coerente (sem rede) | `disabled`; `fail(bad_format)` |

**Prontidão por capacidade** (resumo, derivado das linhas acima): `administration` (`config.valid`, `database.*`), `agents` (`agents.tls`, `package.signing`), `credentials`, `messaging`, `artifacts`, `notifications_email`, `git_export`, `remote_password_check`; cada uma `ready` | `degraded` (motivo) | `disabled` | `unavailable`. Reflete as mensagens que `serve` já emite ("Messaging is disabled: …", "Credential storage is disabled: …"); falha em uma capacidade **não** rebaixa as outras (ARQUITETURA). `--offline` roda só as linhas sem rede (`config.valid`, `artifacts.*`, configurações) e marca o resto `skipped(offline)`. Tempo total ≤ 15 s (**PROVISÓRIO**; cada destino ≤ 5 s, em série).

### Provas exigidas

- **Sem segredo (varredura ponta a ponta):** o teste exporta **canários** em todas as variáveis `TARANTULA_*` (cada chave com 64 hex único, as URLs de banco com senha, os caminhos), roda `doctor`, `config check` e `migrate status` (sucesso e falha: banco inalcançável, chave inválida) e varre **stdout, stderr e arquivos criados**; nenhum canário, nenhum trecho do erro bruto do `sqlx` e nenhum endereço de banco. **Controle positivo:** o mesmo varredor, aplicado a uma saída **deliberadamente vazada** (função de teste), **acha** o canário ([LICOES](../../desenvolvimento/LICOES-REVISAO.md) 9).
- **Sem conexão a ativos:** a base de teste tem um ativo cujo endereço de gerência aponta a um *listener* de armadilha em loopback e um AGENT registrado; após `doctor` completo a armadilha tem **0** conexões (controle: o mesmo *listener* recebe a conexão se o teste mesmo o contata).
- **Só leitura:** `doctor` e `migrate status` não alteram `_sqlx_migrations` nem criam arquivo (instantâneo do diretório de artefatos e contagem de linhas antes e depois, com **migração pendente** presente: continua pendente).
- **Um analisador:** as mesmas fixturas de configuração aceitas/recusadas por `serve` e por `config check` (ambos os modos de PKI, chave repetida, bind não loopback, `PKI_DIR` sem `PKI_KEY`, configuração de NATS incoerente): resposta idêntica.
- **Códigos de saída:** `0`, `3`, `4`, `2`, `1` cada um provocado (migração pendente ⇒ 3; checksum alterado ⇒ 4; argumento desconhecido em `migrate` ⇒ 2 **sem aplicar**).
- **`migrate <argumento-desconhecido>`** não aplica migração (controle positivo: `migrate` puro aplica).
- **Capacidade independente:** com o NATS parado o SERVER continua `ready` na administração e o `doctor` mostra só `messaging` `degraded`.
- **Mutações provadas (até 8):** (M1) imprimir o erro bruto do `sqlx`; (M2) imprimir um prefixo de chave; (M3) transação de leitura/escrita no `migrate status`; (M4) `config check` com regra própria divergente do `serve`; (M5) conectar a um endereço de inventário; (M6) `migrate` aceitando argumento desconhecido; (M7) `warn` saindo com `0`; (M8) tratar `time.nts` como `ok`. Quebrar, rodar `doctor`, restaurar, conferir por hash.

### Dívidas e riscos

- **Mesmo ambiente do serviço:** as variáveis vêm do ambiente do processo (unidade `systemd`, serviço do Windows); quem roda `doctor` precisa do mesmo ambiente ou de `--offline`. A leitura de `EnvironmentFile`/chaves do SCM é da OND-07 (pacotes); aqui só o ambiente atual.
- **`database.migrations` exige a credencial de manutenção** (maior privilégio): o comando falha fechado e a documenta; o `doctor` marca `skipped(not_configured)` quando ela não está no ambiente, não a procura em disco.
- Limiares de espaço e de relógio são provisórios; **medir** antes de afirmar (DEC-015).
- `server_config` refatora `serve()` (arquivo compartilhado `main.rs`): o Integrador aplica; a T6 entrega o módulo e a prova de equivalência, e **não** muda comportamento de `serve` fora do necessário para chamar o novo analisador.

## Implementação, provado, não provado e dívidas (06-T6)

### O que entrou

- `Tarantula-SERVER/src/doctor.rs`: os três comandos, a saída (texto e `--json`), os códigos de saída e `migration_state` (só leitura). `Tarantula-SERVER/src/server_config.rs`: as regras de `config check`. `Tarantula-SERVER/tests/doctor.rs`: 15 testes pelo binário real.
- Aditivo e mínimo em arquivos compartilhados: `src/lib.rs` (2 linhas `pub mod`), `src/main.rs` (só o despacho de `migrate`, `doctor` e `config`), `Tarantula-SERVER/Cargo.toml` (`libc`/`windows-sys`, Dívida 1) e `Cargo.lock` (2 linhas).
- **`migrate` (decisão):** sem argumento continua aplicando (comportamento atual, agora explícito no código); o **único** argumento aceito é `status [--json]`; qualquer outro (`migrate statu`, `migrate --json`, `migrate status x`) sai com **2** antes de abrir conexão e sem aplicar nada. Mensagem de uso em stderr, nada em stdout.
- **Esquemas JSON:** `tarantula.server.doctor/v1` (`status`, `build{version,api_version,os,arch}`, `checks[{id,capability,status,detail_code,metrics}]`, `readiness{capacidade:estado}`), `tarantula.server.config_check/v1` (`status`, `rules[{rule_id,status,detail_code}]`) e `tarantula.server.migrate_status/v1` (`status`, `detail_code`, `applied`, `latest_applied`, `pending[{version,description}]`, `checksum_mismatch[]`, `missing_in_binary[]`, `dirty[]`). O briefing citava `tarantula.cli.doctor/v1`; esse é do `tarantula doctor` do **cliente** (T4), e o do SERVER segue este documento. Estados de prontidão: `ready`, `degraded`, `disabled`, `unavailable` e **`unknown`** (acrescentado: grupo só com linhas `skipped`, ou com `--offline`, não é declarado pronto).
- **Códigos de saída** (do binário do SERVER): `0` ok; `3` ao menos um `warn`; `4` ao menos um `fail` (em `migrate status`: pendente = 3; divergência, ausente no binário, incompleta, banco inalcançável ou sem URL = 4); `2` uso; `1` falha ao escrever o relatório (provada com stdout fechado).
- **Sanitização por construção:** a linha só tem `&'static str` e inteiros; nenhum erro de biblioteca vira texto (o erro do `sqlx` é convertido em `connection_failed` ou `timeout`). O texto humano vem de uma tabela fixa `explain(detail_code)`.
- **Só leitura:** toda conexão de banco usa `default_transaction_read_only=on` (`doctor::read_only`); nenhum arquivo ou diretório é criado. `database.connect` abre o login de *runtime* como o `serve` (`SET ROLE tarantula_runtime` e `verify_runtime_role`) em vez de chamar `connect_runtime`, porque este abre leitura e escrita e imprime o aviso do dono do schema (nome de papel) em stderr.
- **`config check`:** cada regra chama o leitor que o `serve` usa (carregadores de chave de `bootstrap`, `resolve_agent_tls`, `BusConfig::from_lookup`, `relay_from_environment`, `config_for_boot` do S3, `parse_allowed_hosts` e `parse_interval` do Git, `ArtifactConfig` e `SchedulerOptions::from_env`, lista de senhas). Só o bind de loopback e a independência das chaves são condições escritas aqui, porque no `serve` vivem soltas no corpo de `serve()`. As regras do canal de AGENT (chave de artefatos, bind do AGENT, S3, Git, retenção, PKI gerenciada) só valem com o canal ligado, como no `serve`.

### Provado (executado em 11/11/2026)

- Rodada completa: `python -X utf8 tools/verificar.py run --suites doctor`: 15 testes passaram, 0 falharam, 0 ignorados (clone principal e banco de atualização reais, NATS descartável, `TARANTULA_TEST_REQUIRE_DB=1`).
- **Sem segredo:** `no_command_prints_a_secret_on_success_or_failure_and_none_creates_a_file` roda 6 formas de comando em 4 ambientes (banco inalcançável, URL ilegível, chave inválida, arquivo de segredo ausente), com canários em todas as variáveis, prefixos de chave (16 hex), senha de URL, endereço do banco e trechos de erro cru (`Connection refused`, `os error`), e varre stdout e stderr; compara também a listagem do diretório antes e depois. **Controle positivo:** `the_scanner_finds_a_planted_secret_so_a_clean_sweep_means_something`.
- **Só leitura:** com migração pendente (a última some do banco), `migrate status` e `doctor` não a aplicam (contagem de linhas igual, diretório igual); a conexão do comando informa `default_transaction_read_only=on` e recusa `CREATE TABLE`; em banco vazio `status` não cria `_sqlx_migrations`.
- **`migrate`:** argumento desconhecido sai com 2 e **não aplica** (banco vazio continua vazio); controle positivo: `migrate` puro aplica e `status` passa a dizer 0 com todas aplicadas. Cada estado provocado no banco real: pendente (3), checksum alterado (4), incompleta (4), banco à frente do binário (4), restaurado (0).
- **Um só analisador:** 9 fixtures (chave TOTP inválida, bind fora do loopback, chave de credencial e de assinatura repetidas, NATS com usuário e token, SMTP inválido, os dois modos de PKI, `PKI_DIR` sem `PKI_KEY`, chave de artefatos repetida): `config check` falha por **uma** regra com o código esperado e o `serve` real recusa a mesma fixture com a mensagem correspondente; o ambiente-base passa inteiro (controle positivo).
- **Capacidade independente:** com o NATS parado a administração segue `ready` e só `messaging` fica `degraded` (saída 3); com o NATS no ar, `ok`. Login de banco superusuário: `role_privileged` pelo `runtime_guard` (saída 4), sem imprimir a URL.
- **Sem conexão a ativos:** ativo com `management_ip` em loopback, AGENT vinculado e agenda apontando a um *listener* de armadilha: após `doctor` completo, 0 conexões; controle positivo: o teste conecta e a armadilha conta 1.
- **JSON estável (golden):** lista ordenada de `rule_id`; lista de `id`, `status` e `detail_code` e a prontidão do `doctor --offline`; só `build` e `metrics` variam por máquina.

### Mutações (8, todas mortas; quebrar, rodar, restaurar, conferir por hash; 0 sobreviventes)

| # | Mutação | Resultado |
|---|---|---|
| M1 | erro cru do `sqlx` vira o `detail_code` de `migrate status` | morta: `no_command_prints_a_secret_...` |
| M2 | prefixo (16 hex) da chave TOTP impresso em `config check` | morta: `no_command_prints_a_secret_...` |
| M3 | conexão sem `default_transaction_read_only` | morta: `migrate_status_reads_the_banks_state_...` (`SHOW` volta `off`) |
| M4 | bind fora do loopback aceito | morta: `config_check_accepts_a_valid_environment_...` |
| M5 | `migrate` com argumento desconhecido aplica | morta: `migrate_refuses_everything_but_status_...` |
| M6 | `warn` sai com 0 | morta: `exit_code_follows_the_worst_status` (unidade) |
| M7 | `time.nts` como `ok` | morta: `the_offline_doctor_..._json_is_stable` (golden) |
| M8 | divergência de checksum não detectada | morta: `migrate_status_reads_the_banks_state_...` (esperava 4 e `checksum_mismatch`) |

### Não provado e dívidas

1. **Dependências:** `libc =0.2.190` (Unix) e `windows-sys =0.61.2` (Windows, features `Win32_Foundation` e `Win32_Storage_FileSystem`) viraram dependências **diretas** do SERVER para `artifacts.space`: mesmas versões já fixadas pelo AGENT, nenhuma crate nova no lockfile (o contrato desta tarefa já previa isso, e o briefing dizia "sem dependência nova": o Gerente confirma ou manda reverter, caso em que `artifacts.space` vira `skipped`). Só o caminho Windows foi executado; o `statvfs` (Unix) **compila por `cfg` mas não foi executado** (sem Linux nesta máquina).
2. **`serve` não chama `server_config`:** a equivalência é provada por fixtures contra o binário real, não por código compartilhado, e as duas condições escritas em `server_config` (loopback, independência) duplicam as de `serve()`. Refatorar `serve()` para chamar o módulo é do Integrador (arquivo compartilhado).
3. **`credentials.vault` não compara com a chave registrada:** a única rotina que a lê (`register_credential_key_check`) **grava** na primeira chamada, e o `doctor` é só leitura. Ele confere só a forma e a independência (detail `read_only_no_registration_check`). Uma rotina de leitura exigiria migração (fora desta tarefa).
4. **`messaging.nats` não confere o *stream*:** `Bus` só oferece `ensure_stream`, que cria. O `doctor` mede só a conexão (5 s). **`remote_password_check.config`** fica `skipped(stored_in_database)`: a configuração mora no banco, não no ambiente.
5. **Validade do certificado do SERVER:** lida pelo parser interno (perfil P-256 da PKI do projeto); certificado externo de outro tipo sai `skipped(certificate_not_parsable)`. Na PKI gerenciada, a validade da intermediária e da raiz vem de `pki::cli::status`. `agents.tls` foi exercitado só com arquivos ausentes e com a configuração `external`; **sem teste com certificado real**.
6. **`role_peer_member` não tem teste** (exige papel de teste no cluster). A classificação do erro do `runtime_guard` depende do texto de suas mensagens (prefixo e a frase "é membro de"): se elas mudarem, o código cai em `role_privileged` (falha fechada, só perde precisão).
7. **Armadilha de ativo:** o `doctor` não tem código que leia inventário; a prova cobre o endereço de ativo e de agenda. O S3 e o SMTP não puderam ser apontados à armadilha (a validação recusa loopback), então para eles vale a ausência de código de rede (só configuração).
8. Limiares (espaço 10 %, 5 GiB e 1 GiB; relógio 2 s e 30 s; validade 30 dias; 5 s por destino) são **PROVISÓRIOS** (DEC-015, nada foi medido). A suíte leva cerca de 2 a 3 min, quase tudo em esperas de 5 s por destino.
9. (Corrigido em REV2) `migrate` (aplicar) imprimia o erro da biblioteca em falha; agora imprime só um código fixo.

### Revisão do Sênior (REV2)

Trilha `rv2`, 11/11/2026.

**Corrigido:**

1. **Não se declara pronto o que não foi provado.** `credentials.vault` (`read_only_no_registration_check`) passou de `ok` a `skipped`, e `agents.tls` (`certificate_not_parsable`) já era `skipped`; `readiness()` agora devolve `unknown` quando o grupo tem uma linha `skipped` cujo código **não** é `not_configured` (o que o doctor não leu, não o que falta configurar). Teste `a_line_the_doctor_cannot_prove_never_makes_its_group_ready`: com a chave de credenciais configurada o grupo `credentials` é `unknown`; sem ela, `disabled` (controle). O *golden* de `--offline` não mudou (a chave de credenciais não está no ambiente mínimo).
2. **`migrate` puro** (`main.rs`, só o ponto de `migrate`): o erro cru da biblioteca virou código fixo do mesmo vocabulário de `migration_state` (`connection_failed`, `checksum_mismatch`, `dirty`, `missing_in_binary`, `migration_failed`, `migration_database_url_missing`) por `doctor::migrate_error_code`. O teste planta usuário, senha, banco e endereço (`CANARY`) na URL e exige `stopped: connection_failed` sem nenhum deles, nem "os error".
3. O literal de quebra de linha partido em `doctor.rs` virou `"\n"`.

**Mutações (3; quebrar, rodar a suíte `doctor`, restaurar, conferir por SHA-256):**

| # | Mutação | Onde | Morta por |
|---|---|---|---|
| B1 | `readiness` ignora a linha `skipped` que não é `not_configured` (só o grupo todo `skipped` dá `unknown`) | `doctor.rs` | `a_line_the_doctor_cannot_prove_never_makes_its_group_ready` (o grupo `agents`: `package.signing` provada ao lado de `agents.tls` não lida) |
| B2 | `credentials.vault` de volta a `ok` | `doctor.rs` | o mesmo teste (a linha e a prontidão `unknown`) |
| B3 | `migrate` imprime o erro cru da biblioteca | `main.rs` | `migrate_refuses_everything_but_status_with_exit_2…` (o texto "pool timed out…" aparece no stderr) |

As três **mortas**, arquivos restaurados e conferidos por SHA-256. A primeira versão do teste **não** matava B1 (o grupo `credentials` tem uma só linha, então `unknown` saía do ramo "tudo `skipped`"): o teste ganhou o grupo `agents`, em que a linha provada e a não provada convivem. O *golden* de `--offline` e o resto da suíte não mudaram.

**Dívidas registradas (não corrigidas):**

- `serve()` **não chama `server_config`**: a regra de loopback e a de independência de chaves existem duas vezes (em `serve()` e em `server_config`) e a equivalência só é provada por fixtures contra o binário real.
- `role_peer_member` é classificado **por texto** da mensagem do `runtime_guard` (prefixo e a frase "é membro de"); se o texto mudar o código cai em `role_privileged` (falha fechada, perde precisão) e continua **sem teste** (exige papel de teste no cluster).
- `agents.tls` com certificado real continua sem teste (só arquivo ausente e `external`).
