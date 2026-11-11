> Parte do [CONTRATO-CLI](../CONTRATO-CLI.md) (índice, matriz de permissões, regras transversais, arquivos compartilhados e perguntas abertas). Um arquivo por tarefa: trilhas paralelas editam arquivos diferentes. **Rascunho (06-T1); nada implementado. Revisão do Sênior sim (sanitização, sem segredo): ainda não feita.**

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
