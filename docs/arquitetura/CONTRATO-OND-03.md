# OND-03 — Contrato de coleta, versionamento e modelos

**Estado: contrato parcial.** Esta página nasce com a seção **1. Modelos de equipamento** (tarefa 03-T3, trilha D1) e ganhou **Diff de texto** (03-T15, trilha F1). As demais seções da onda (mensageria, credenciais, artefatos, retenção, Git/S3, agendas) serão acrescentadas pelas respectivas tarefas; o que não estiver aqui não tem contrato executável. A execução de modelos pelo AGENT (03-T4 em diante) ainda não existe: tudo abaixo descreve o esquema, a publicação e a leitura. **Nada neste documento declara compatibilidade com algum equipamento** (DEC-016/017/113): um modelo descreve como coletar; "validado" só nasce de evidência anexada no registro.

Fontes: [DECISOES](../DECISOES.md) DEC-016, 017, 038, 113, 114, 126, 127; [ARQUITETURA](ARQUITETURA.md) (seção DeviceModel); [roadmap](../superpowers/plans/2026-10-22-roadmap-produto-completo.md) 3.3 (03-T3, 03-T19). Código: [`crates/device-model`](../../Tarantula-SERVER/crates/device-model), [`src/models.rs`](../../Tarantula-SERVER/src/models.rs), migração [`0070_device_models.sql`](../../Tarantula-SERVER/migrations/0070_device_models.sql). Esquema JSON gerado: [`protocol/schemas/device-model.v1.schema.json`](../../Tarantula-SERVER/protocol/schemas/device-model.v1.schema.json).

## 1. Modelos de equipamento (`tarantula.model/v1`)

### 1.1 Princípios

- **Declarativo, sem código.** O modelo é JSON; não há script, plugin nem biblioteca nativa carregada em execução (DEC-017). Comportamentos fora do que o esquema expressa exigem um conector Rust compilado, não um campo novo.
- **O mesmo código no SERVER e no AGENT.** O crate `tarantula-device-model` faz leitura estrita, validação, herança, forma canônica e hash; o SERVER valida/publica e o AGENT (03-T4) abrirá o modelo publicado pelo mesmo caminho (`Published::open`).
- **Falha fechada.** Chave desconhecida, versão de esquema diferente, hash divergente, expressão regular fora dos tetos, comando com caractere de controle: o modelo é recusado inteiro. Nunca se lê "o que dá".
- **Modelos pertencem à instalação**, não a uma organização.

### 1.2 Semântica dos comandos

`send.text` e os `commands` de uma ação são **texto enviado à sessão do equipamento** (SSH/Telnet) seguido do fim de linha escolhido pelo motor. Nunca são argumento de processo, linha de um shell local nem interpolados por um shell do hospedeiro. Não existe transporte `argv` nesta versão; por isso:

- metacaracteres de shell (`|`, `;`, `>`, `$(`...) **são texto comum** (`show running-config | include ^hostname` é um comando legítimo) e **não** são recusados;
- o que se recusa é o que altera a **fronteira** do comando: NUL, `\n`, `\r`, `\t`, ESC e qualquer caractere de controle (inclusive C1 e DEL), além de caracteres de direção/largura zero/tag Unicode;
- a única interpolação é `{{nome}}` (nome `[a-z][a-z0-9_]{0,47}`). Em fluxos e `session_init` o conjunto é fechado: `username`, `password`, `enable_secret`; um passo que usa `password` ou `enable_secret` **precisa** de `"secret": true` (o motor não registra nem ecoa esse envio). Em ações, os nomes são os parâmetros tipados declarados;
- um transporte futuro que entregue comandos como argv exigirá **nova versão do esquema** com a proibição de metacaracteres naquele campo.

Parâmetros de ação (`params`) são tipados: `string` (`pattern`, `max_len` ≤ 256), `integer` (`min`/`max` dentro de `i32`), `enum` (valores únicos) e `boolean`. O padrão de uma `string` é exigido sobre o **valor inteiro**: o validador e o AGENT o compilam como `\A(?:padrão)\z`, então ancorar com `^...$` é opcional e não muda o resultado (um `^ok|zz$` casa só `ok` ou `zz`). O padrão precisa compilar sozinho (um `a)|(b` que tentasse fechar o embrulho é recusado) e **não pode admitir** nenhum caractere de controle (C0, DEL, C1 inclusive o CSI de 8 bits U+009B), de direção (U+202A–202E, U+2066–2069, U+061C), de largura zero, de formatação invisível nem de "tag" (U+E0000–E007F): o validador testa o padrão contra cada um deles, sozinho e entre letras (`pattern_accepts_control_characters`). **A OND-04 só interpola um valor num comando se `Param::accepts(valor)` devolver `true`.** `accepts` recusa sempre qualquer caractere disfarçado (o mesmo conjunto), texto acima de `max_len` caracteres ou vazio, valor que não case o padrão inteiro, inteiro fora do intervalo ou com forma não canônica (`+3`, `01`, `-0`, dígitos não ASCII), valor fora do `enum` e booleano diferente de `true`/`false`; não confia na validação do modelo (um padrão inválido não aceita nada). Ações são apenas **declaradas** nesta onda (sem execução); só `ssh` e `telnet` podem ter ações.

### 1.3 Estrutura do documento

Todas as estruturas recusam chave desconhecida. Campos opcionais ausentes e vazios têm a mesma forma canônica.

| Campo | Obrig. | Conteúdo |
|---|---|---|
| `schema` | sim | exatamente `tarantula.model/v1` (outra coisa: `UnsupportedSchema`, antes de qualquer outra leitura) |
| `id` | sim | `[a-z0-9][a-z0-9._-]{0,62}` (nunca 64 caracteres: não se confunde com um hash) |
| `title` | não | texto exibível ≤ 120 caracteres |
| `extends` | não | até 4 identificadores de modelos-base (só na autoria; ver 1.6) |
| `identity` | sim | `vendor`, `platform`, `family` (≤ 64) e `firmware`: faixas `{min?, max?}` (texto opaco; ≥ 1 limite) |
| `detection` | não | `banner`, `prompt`, `sys_descr` (regex) e `sys_object_id` (prefixos OID numéricos), até 16 por lista |
| `transports` | não | lista **ordenada** (a ordem é a preferência), até 4, sem repetir `kind`: `ssh`, `telnet`, `rest`, `snmp`. `rest` exige `allowed_path_prefixes`; `snmp` exige `snmp_versions` (`v2c`/`v3`) |
| `session_init` | não | passos `send`/`expect` de login/enable/paginação, até 32 |
| `flows` | não | mapa nome → `{transport, capability, steps}`; até 32 fluxos, 1 a 64 passos |
| `facts` | não | mapa nome → `{from: "<fluxo>.<captura>", extract}`; extração `regex{pattern, group}` (sessão de texto), `json_pointer{pointer}` (REST), `oid{oid}` (SNMP) |
| `normalization` | não | `volatile_lines`: regex de linhas ocultadas na representação normalizada |
| `sanitization` | não | mapa nome → `{pattern, replacement}` (redação de segredos) |
| `actions` | não | mapa nome → `{transport, description?, params, preconditions, commands}` (OND-04) |
| `capabilities` | não | `config.collect`, `facts.collect`, `status.probe`, `interfaces.collect`, `neighbors.collect`, `config.restore` |
| `limits` | não | `max_bytes` (8 MiB), `max_lines` (200 000), `max_duration_ms` (120 000), `step_timeout_ms` (15 000); entre parênteses o padrão |
| `fixtures` | não | referências `{id, sha256}` a fixtures sanitizadas (o conteúdo não vai no modelo) |
| `maturity` | não | mapa entrada → estado (1.7) |
| `resolved` | não | proveniência da herança, **gravada pela publicação**; o autor não pode fornecê-la |

Passos (`op`): `send{text, secret?}`, `expect{pattern, timeout_ms?}`, `capture{name, until, max_bytes?, max_lines?, timeout_ms?, paginate?{pattern, send, max_pages}}` (sessão de texto, só em fluxos), `request{path, capture, max_bytes?, timeout_ms?}` (REST, sempre GET), `snmp_get{oid, capture}`, `snmp_walk{oid, capture, max_rows?, max_bytes?, timeout_ms?}`. Cada passo só vale para o transporte do fluxo. Limites por passo não podem exceder os do modelo (`out_of_range`). `request.path` é um caminho relativo (sem esquema, host, `..`, `//`, `%`, `\`, `#`; consulta opcional com `[A-Za-z0-9=&_.,-]`) e precisa começar por um dos `allowed_path_prefixes`: **nenhuma URL vem do conteúdo coletado**.

Referências cruzadas conferidas na forma plana: transporte do fluxo/ação declarado; capacidade do fluxo declarada; `facts.*.from` aponta para uma captura existente e a extração serve ao transporte dela; pré-condições apontam para fatos; chaves de `maturity` apontam para transporte declarado e, com capacidade, para um fluxo (ou ação `config.restore`) existente.

Exemplo mínimo (não é um fabricante real): [`models/examples/cli-minimal.json`](../../Tarantula-SERVER/models/examples/cli-minimal.json). O catálogo inicial vem na 03-T19.

### 1.4 Limites

| Limite | Valor |
|---|---|
| bytes do documento (autoria ou publicado) | 256 KiB |
| aninhamento JSON | 10 níveis |
| valores JSON (nós) | 20 000 |
| expressões regulares por modelo (todas as listas) | 128 |
| `extends` / profundidade da cadeia de herança | 4 / 4 |
| fluxos / passos por fluxo / `session_init` | 32 / 64 / 32 |
| fatos / ações / parâmetros por ação / comandos por ação | 128 / 32 / 16 / 32 |
| redações / linhas voláteis / fixtures / entradas de maturidade | 64 / 64 / 64 / 64 |
| comando (`send.text`, `commands[]`) | 512 caracteres |
| regex (fonte) / programa compilado / cache do DFA | 512 bytes / 128 KiB / 256 KiB |
| tetos dos limites do modelo | 64 MiB, 2 000 000 linhas, 3 600 000 ms por fluxo, 300 000 ms por passo (mínimo 100 ms), 10 000 páginas, 1 000 000 linhas SNMP |

Os valores estão em [`limits.rs`](../../Tarantula-SERVER/crates/device-model/src/limits.rs); mudar um valor é mudar este contrato.

### 1.5 Expressões regulares

Todas passam por `pattern::compile` (o AGENT usa a mesma função). O crate `regex` usa autômatos finitos: o tempo de uma busca é **linear** no texto; não há retrocesso catastrófico (`(a+)+$` é aceita e inofensiva) e **lookaround e backreference são sintaxe recusada**. O que se controla é o tamanho: fonte ≤ 512 bytes, programa compilado ≤ 128 KiB, cache do DFA ≤ 256 KiB, aninhamento ≤ 16, no máximo 128 expressões por modelo.

**Pior caso de memória por modelo:** 128 × (128 KiB de programa + 256 KiB de cache de DFA preguiçoso) = 48 MiB, só enquanto todas as expressões do modelo estão compiladas (o AGENT mantém as de um fluxo em uso; o validador compila uma por vez e descarta). Cada classe Unicode `\w` custa de 64 a 128 KiB de programa: duas cabem, **três (`\w+@\w+\.\w+`) já não**. Para padrões com várias classes use `(?-u)` ou classes ASCII (`[A-Za-z0-9_]`); um conjunto de 128 expressões com duas classes `\w` cada compila (teste `a_model_at_the_regex_limit_still_compiles_with_realistic_heavy_patterns`).

Também se recusa: padrão vazio, com caractere de controle, ou que **devolve casamento vazio** em `""`, `"a"`, `" a "` ou `"a\nb"` (`find_iter`): `a*`, `\b`, `\B`, `(?m)$`, `x*|y`. Um casamento vazio casaria em qualquer posição: um `expect` instantâneo, uma paginação sem fim, uma redação que insere o texto novo entre os caracteres. **É uma heurística por sondas curtas**, não prova que nenhum texto produz casamento vazio.

Redação (`sanitization.*.replacement`): só `${N}` com N ≥ 1 existente no padrão e `$$`; `${0}` (o trecho inteiro) e as formas `$1`/`$nome` são recusadas. A semântica de **onde** cada padrão é aplicado (por linha ou no buffer acumulado da sessão) é do motor da 03-T4 e será congelada ali.

### 1.6 Herança

Resolvida **na publicação**; o modelo publicado é plano e imutável.

- Ordem: os modelos de `extends`, na ordem da lista (o último sobrepõe o anterior), e por cima o próprio modelo.
- Mapas nomeados (`flows`, `facts`, `actions`, `sanitization`): união por nome, o de cima vence. **Uma redação herdada pode ser sobrescrita, nunca removida.**
- Listas ordenadas (`transports`, `session_init`, `detection.*`, `normalization.volatile_lines`): a lista de cima substitui a de baixo quando não é vazia.
- `capabilities` e `fixtures`: união; `limits`: campo a campo; `identity`, `id`, `title`, `maturity`: sempre os do próprio modelo (**maturidade não é herdada**).
- Recusados: ciclo (`InheritanceCycle`, com o caminho), o modelo estender a si mesmo, cadeia acima de 4, modelo-base ausente. O resultado grava `resolved: {from: [{id, sha256}], depth}` com o hash exato de cada base usada.
- No registro o modelo-base é a **versão mais recente publicada** do identificador no momento da publicação do filho; republicar o mesmo filho depois que a base ganhou versão gera outros bytes (outro hash, próxima versão do filho), como deve ser.
- `tarantula-server models validate ARQ --lib DIR` resolve a herança por uma pasta de modelos de autoria, sem banco.

### 1.7 Maturidade e evidência

Estados por entrada: `required`, `in_development`, `validated_simulator`, `validated_device`, `known_failure`, `not_applicable`. A chave da entrada é `<transporte>` ou `<transporte>/<capacidade>`.

- No **documento** só valem `required`, `in_development`, `known_failure` e `not_applicable`. Declarar `validated_*` é recusado (`validated_requires_registry_evidence`): compatibilidade sem evidência não existe (DEC-016/017). O estado declarado é o ponto de partida gravado no registro.
- No **registro**, `validated_simulator` exige uma evidência `simulator` com resultado `passed` para o mesmo modelo e a mesma entrada; `validated_device` exige uma evidência `device` (equipamento físico) `passed`. Uma evidência `failed`, de outra entrada, de outro modelo ou do outro tipo é recusada (gatilho do banco, `23514`). Reduzir o estado não exige evidência. Nenhuma ferramenta desta versão produz evidência `device`: simulador não certifica suporte físico (DEC-113) e equipamento real está fora do escopo autorizado.
- Evidência (somente anexação, nunca alterada): `persona` (≤ 120), `image_digest` SHA-256 da imagem do simulador (obrigatório para `simulator`, proibido para `device`), `result_sha256` do registro sanitizado da execução e `outcome` (`passed`/`failed`). Anexar evidência **não** muda a maturidade; `set-maturity` é um passo separado e auditado. **Retirar um modelo é marcar `known_failure`** nas entradas afetadas (com `set-maturity`): não existe exclusão nem versão "retirada"; o histórico e as evidências permanecem.

### 1.8 Forma canônica e hash

Forma canônica: UTF-8 sem BOM, sem espaços, chaves de cada objeto em ordem de bytes UTF-8 (as chaves do modelo são ASCII), somente inteiros (ponto flutuante é recusado), strings na escape mínima do `serde_json`. O **hash** é o SHA-256 desses bytes (64 hexadecimais minúsculos) e é o identificador imutável do modelo publicado. A ordem das chaves e os espaços do arquivo de autoria não mudam o hash. Chave repetida no mesmo objeto é **recusada** (`DuplicateKey`): "vale a última" esconderia uma regra de redação de quem revisa o arquivo.

`Published::open(bytes, hash)` (consumo): confere tamanho, **hash**, leitura estrita, validação da forma plana e que os bytes **são** a forma canônica (um mesmo hash identifica uma única sequência de bytes).

### 1.9 Registro (banco; migração 0070)

| Tabela | Conteúdo | Escrita |
|---|---|---|
| `device_models` | `model_sha256` (PK, `CHECK = sha256(canonical)`), `model_id`, `version` (atribuída: 1, 2, ...; `UNIQUE (model_id, version)`), `canonical`, metadados | só `publish_device_model_console` |
| `device_model_maturity` | estado por (modelo, entrada), com a evidência que o sustenta | `publish...` (inicial) e `set_device_model_maturity_console` |
| `device_model_evidence` | evidências (identity, somente anexação) | `attach_device_model_evidence_console` |

- **Imutabilidade.** `UPDATE`, `DELETE` e `TRUNCATE` de modelos e evidências são recusados por gatilho para **todo papel que a aplicação usa**: o login do runtime, o do console e as rotinas (que rodam como dono). Quem detém a **credencial de manutenção** (o dono do schema ou um superusuário) ainda pode desligar um gatilho: a garantia é contra os papéis da aplicação, e o `CHECK` do hash junto com `Published::open` denunciam adulteração. Mesmo hash = idempotente (`created = false`, nenhum evento de auditoria novo); mesmo identificador com outros bytes = próxima versão; nada é sobrescrito. Serialização por identificador (trava consultiva), então publicações concorrentes não duplicam hash nem versão.
- **RLS (todas com `FORCE`).** `tarantula_runtime` só tem `SELECT`, sob a política `runtime_session_context_matches()`: **qualquer sessão viva** lê, nenhuma outra leitura vê linhas. Nenhum privilégio de escrita ao runtime. `tarantula_recovery` (console) **não tem privilégio de tabela**: usa só as rotinas `SECURITY DEFINER` (`publish_/attach_…_evidence_/set_…_maturity_/list_/latest_device_model(s)_console`), às quais o runtime não tem `EXECUTE`.
- **O banco confere de novo** o que pode: hash dos bytes e o hash esperado, UTF-8/JSON, `schema`, ausência de `extends`, `identity`, formato do `id`, estados de maturidade declaráveis. A validação de conteúdo (regex, referências, limites) é do crate, executada pelo CLI antes de publicar. **Bytes publicados direto pela rotina SQL** (por quem tem o papel de console) que passem pelas conferências do banco, mas não pelas do crate, são **recusados na abertura pelo AGENT** (`Published::open`): o registro não os transforma em suporte. `models list` em texto passa vendor, plataforma e família por `printable` antes de escrever no terminal (esses nomes podem ter chegado pela rotina).
- **Auditoria** (ator nulo, `actor: console`): `model.published`, `model.evidence_attached`, `model.maturity_changed` com hash, identificador, versão, entrada, estados e `evidence_id`.

### 1.10 Linha de comando

`tarantula-server models` (papel de console, como `pki`; sem rede):

| Comando | Banco | Efeito |
|---|---|---|
| `validate ARQ [--lib DIR]` | não | lê, valida, resolve a herança e imprime identificador, hash e tamanho canônico; erros por caminho (`flows.x.steps[1].until: pattern_invalid`) |
| `publish ARQ` | sim (console) | resolve `extends` pelas últimas versões do registro, valida, publica; imprime `publicado` ou `ja publicado (sem alteracao)` |
| `list [--json]` | sim (console) | todas as versões, ordenadas por (identificador, versão) |
| `attach-evidence HASH --entry E --kind simulator\|device --persona T [--image-digest H] --result H --outcome passed\|failed` | sim | anexa evidência; não altera maturidade |
| `set-maturity HASH --entry E --state S [--evidence-id N]` | sim | altera a maturidade (regras de 1.7) |

O banco vem de `TARANTULA_RECOVERY_DATABASE_URL` pelo mesmo guarda de papel do console (`runtime_guard::connect_recovery`): login superusuário, com BYPASSRLS, dono do schema, ou que não seja membro de `tarantula_recovery`, é recusado. Mensagens de erro nunca carregam a cadeia de conexão.

### 1.11 API de leitura

Qualquer conta autenticada (sem vínculo com organização; sessão com troca de senha pendente recebe `403 password_change_required`). `401` vem antes de qualquer validação da consulta. Descrita em [`admin.openapi.yaml`](../../Tarantula-SERVER/protocol/admin.openapi.yaml).

- `GET /api/v1/models?cursor&limit&model_id` — metadados e maturidade de cada versão, ordenados por (`model_id`, `version`), cursor por chave (`limit` 1–100, padrão 50). **Não** traz o documento.
- `GET /api/v1/models/{modelSha256}` — uma versão imutável: metadados, `model` (o documento canônico), maturidade e evidências. `ETag` é o hash. O servidor confere o hash dos bytes antes de servi-los (`503` se divergir). `400` para hash que não seja 64 hexadecimais minúsculos; `404` se não existe.

Não há escrita pela API: publicar é ato do console (a WEB não publica modelos nesta onda).

### 1.12 Códigos de defeito (`Issue.code`)

Estáveis; aparecem com o caminho do campo. Estrutura: `invalid_id`, `invalid_text`, `invalid_name`, `invalid_version`, `invalid_oid`, `invalid_pointer`, `invalid_path`, `invalid_key`, `invalid_count`, `invalid_parent`, `invalid_entry`, `invalid_integer_range`, `empty`, `duplicate`, `range_without_bounds`, `too_many_items`, `too_many_regexes`, `out_of_range`, `exceeds_max_duration`. Regex: `pattern_empty`, `pattern_too_long`, `pattern_control_character`, `pattern_invalid`, `pattern_too_complex`, `pattern_matches_empty`, `pattern_accepts_control_characters`. Redação: `replacement_too_long`, `replacement_control_character`, `replacement_invalid_reference`, `replacement_whole_match`, `replacement_unknown_group`. Comandos: `command_empty`, `command_too_long`, `command_control_character`, `placeholder_unterminated`, `placeholder_invalid_name`, `placeholder_unknown`, `secret_flag_required`. Fluxos e referências: `step_not_allowed_for_transport`, `transport_not_declared`, `capability_not_declared`, `duplicate_transport`, `duplicate_capture`, `no_session_transport`, `required_for_rest`, `only_for_rest`, `required_for_snmp`, `only_for_snmp`, `path_outside_allowed_prefixes`, `unknown_capture`, `unknown_group`, `unknown_fact`, `extract_does_not_fit_capture`, `value_required`, `value_not_allowed`, `actions_need_session_transport`, `no_flow_for_entry`, `validated_requires_registry_evidence`. Herança: `extends_self`, `extends_unresolved`, `resolved_forbidden_in_source`. Erros de documento (não são `Issue`): `TooLarge`, `TooDeep`, `TooManyNodes`, `DuplicateKey`, `FloatNotAllowed`, `Parse`, `UnsupportedSchema`, `InheritanceCycle`, `InheritanceTooDeep`, `MissingParent`, `HashMismatch`, `NotCanonical`.

### 1.13 Esquema JSON e deriva

`protocol/schemas/device-model.v1.schema.json` é a saída de `schema::json_schema()` (rodar com `TARANTULA_UPDATE_GOLDEN=1 cargo test -p tarantula-device-model --test schema` regera o arquivo). `schemars` não foi adotada (a derivação exigiria baixar `schemars_derive`, ausente do cache offline): o esquema é montado com os mesmos vocabulários e tetos do validador, e o teste `tests/schema.rs` falha (a) se o arquivo comitado divergir da saída, (b) se qualquer estrutura divergir, nos dois sentidos, das propriedades aceitas pelo tipo Rust (lidas da mensagem de erro de "campo desconhecido" do `serde`), (c) se o modelo de exemplo não satisfizer o esquema. O esquema descreve a **forma**; as regras de conteúdo (1.2–1.6) são do validador.

### 1.14 Relatório de dependências (P-01)

`tarantula-device-model` declara 4 dependências, **todas já no `Cargo.lock`** (nenhuma crate nova foi baixada; o lock ganhou apenas a entrada do crate novo). Versões exatas fixadas.

| Crate | Versão | Licença | Uso |
|---|---|---|---|
| `regex` | 1.13.1 | MIT OR Apache-2.0 | expressões regulares em tempo linear (recursos padrão). **Dependência direta nova**: já estava fixada no `Cargo.lock` como transitiva |
| `ring` | 0.17.14 | Apache-2.0 AND ISC | SHA-256 (já dependência direta do SERVER/AGENT) |
| `serde` | 1.0.229 | MIT OR Apache-2.0 | tipos |
| `serde_json` | 1.0.154 | MIT OR Apache-2.0 | leitura/escrita JSON |

Transitivas (todas já resolvidas no lock): `regex-automata` 0.4.18, `regex-syntax` 0.8.11, `aho-corasick` 1.1.5 (Unlicense OR MIT), `memchr` 2.8.3 (Unlicense OR MIT), `serde_core`/`serde_derive` 1.0.229, `itoa` 1.0.18, `zmij` 1.0.23 (MIT), `untrusted` 0.9.0 (ISC), `cc` 1.8.0, `find-msvc-tools` 0.1.14, `shlex` 2.0.1, `getrandom` 0.2.17, `cfg-if` 1.0.5, `proc-macro2` 1.0.107, `quote` 1.0.47, `syn` 3.0.9, `unicode-ident` 1.0.27 ((MIT OR Apache-2.0) AND Unicode-3.0). Nenhuma de criptografia ou rede nova; nenhuma licença copyleft. `schemars` (candidata) **não** foi adicionada, pelo motivo da 1.13. O SERVER ganhou a dependência de caminho `tarantula-device-model`.

### 1.15 Provas

Sem banco: `cargo test -p tarantula-device-model` (39 testes de modelo, 5 de fuzz determinístico com semente fixa e gerador próprio, 4 de esquema). Com o PostgreSQL descartável (`TARANTULA_TEST_REQUIRE_DB=1`, dono NOSUPERUSER NOBYPASSRLS, `TARANTULA_TEST_MIGRATION_DATABASE_URL`, `TARANTULA_TEST_DATABASE_URL`, `TARANTULA_TEST_RECOVERY_DATABASE_URL` e, para dois testes, `TARANTULA_TEST_SUPERUSER_DATABASE_URL`): `cargo test -p tarantula-server --test models` (17 testes). As suítes `contract` e `migrations_checksums` cobrem a rota↔OpenAPI e a linha da 0070 no manifesto. Cada regra de proteção foi provada por mutação (quebrar a regra, ver o teste falhar, restaurar); a lista consta do relatório da tarefa.

### 1.16 Limites conhecidos

- A semântica de execução (onde cada padrão se aplica, eco/mascaramento de `secret`, fim de linha, paginação) é da 03-T4 e ainda não existe.
- `firmware` é texto opaco; não há ordem de versões por fabricante.
- `detection` é declarada mas ainda não há um detector.
- Um modelo-base é sempre a versão mais recente do registro no instante da publicação do filho; não há fixação por hash na autoria.
- O validador do banco é uma segunda barreira parcial; a validação de conteúdo roda no CLI. Quem tiver o papel de console e chamar a rotina SQL diretamente com bytes que passem as verificações do banco, mas não as do crate, publica um modelo que o AGENT (`Published::open`) recusará: o consumo valida de novo, e o registro não transforma isso em suporte.

## Credenciais (03-T9)

Escopo: perfis de credencial por organização e vínculo ativo↔credencial no SERVER (`src/credential_profiles.rs`, migração
`0080_credential_profiles.sql`, `Tarantula-SERVER/protocol/admin.openapi.yaml`). **Fora daqui (03-T10):** entrega ao AGENT
(`CredentialBundle`), cofre local do AGENT, cofre externo, política de expiração DEC-026 em execução.

### Tipos e dados

| Tipo | Identificador (não secreto, `username`) | Segredo (somente-escrita) |
|---|---|---|
| `ssh_password` | obrigatório | `password` |
| `ssh_key` | obrigatório | `private_key` (texto PEM/OpenSSH, até 16 KiB); `passphrase` opcional |
| `telnet_password` | opcional (DEC-038: o transporte continua exigindo os dois interruptores) | `password` |
| `snmp_v2c` | ausente | `community` |
| `snmp_v3` | obrigatório (nome de segurança USM) | `auth_password`, `priv_password` (ambos opcionais; `priv` só com `auth`) |
| `https_token` | ausente | `token` (até 4 KiB) |
| `https_basic` | obrigatório | `password` |

Metadados visíveis: `id`, `name` (único por organização sem caixa, entre os perfis não excluídos), `type` (imutável), `description`,
`username`, `expires_at_unix_seconds` (opcional; primeiro segundo sem validade), `state` (`active`/`expired`, calculado), `revision`
(ETag, move a cada mudança, inclusive do segredo), `secret_revision` (move só na troca do segredo). Protocolos SNMPv3 (SHA/AES) e outros
parâmetros não secretos de transporte viajam com o transporte em 03-T10, não aqui.

### Segredo: invariantes

1. **Somente-escrita.** Nenhuma resposta (criação, leitura, lista, rotação, exclusão), evento de auditoria, registro de idempotência,
   Problem Details ou tabela em claro contém o segredo, o seu tamanho ou um resumo dele (varredura por marcador sentinela em
   `tests/credential_profiles.rs`, com controle positivo).
2. **Cifra.** AES-256-GCM (`ring`), nonce aleatório de 96 bits por gravação, chave dedicada `TARANTULA_CREDENTIAL_KEY` (64 hex)
   derivada por HKDF-SHA256 com sal e rótulos próprios (`tarantula/server/credentials/v1`); independente de `TARANTULA_TOTP_KEY`,
   `TARANTULA_ARTIFACT_KEY` e `TARANTULA_PKI_KEY` (o `serve` recusa chave igual a qualquer outra definida). Ausente: o SERVER sobe, a
   leitura de metadados funciona e toda gravação de segredo responde `503 credential_encryption_unavailable` sem gravar nada (falha
   fechada); definida e inválida: não sobe.
   **Valor de verificação da chave:** o primeiro `serve` com a chave grava `HMAC(subchave, "kcv")` em `credential_key_check` (uma linha,
   migração 0080) pela rotina `register_credential_key_check` (SECURITY DEFINER, fechada a `PUBLIC`, executável pelo runtime; a tabela
   não é legível nem gravável pelo runtime, e a rotina só insere se a linha não existe, então uma chave errada nunca substitui a
   registrada). Todo início seguinte compara em tempo constante e **recusa subir** se `TARANTULA_CREDENTIAL_KEY` estiver definida e
   diferir (mensagem fixa, sem chave nem valor). Sem chave definida: sobe como antes. Escolha: gravar pelo próprio `serve` (credencial de
   runtime, via rotina) em vez de um comando de console, porque é o único caminho que existe em toda instalação e a rotina não permite
   troca; quem tem a credencial de manutenção ainda pode editar a linha. **Rotação futura:** coluna `scheme` (hoje 1) nomeia a derivação;
   trocar a chave exige um comando de manutenção que reabre cada segredo com a chave antiga, recifra com a nova (nova `secret_revision`) e
   só então troca a linha, numa transação, tudo fora da aplicação em execução; não implementado.
3. **AAD** = rótulo de versão + organização + perfil (cada parte com prefixo de comprimento) + `secret_revision` (8 bytes). Abrir com
   outra organização, outro perfil ou outra revisão falha; um texto cifrado copiado para outro perfil não abre.
4. **Rotação.** `PUT .../secret` (If-Match) avança `revision` e `secret_revision` em 1 e regrava o texto cifrado para a revisão nova; nada
   selado para a revisão anterior vale para o perfil. A entrega futura (03-T10) deve cifrar/assinar para `(perfil, secret_revision)` e
   recusar o que não bater.
5. **Idempotência.** O resumo do pedido que carrega segredo é HMAC-SHA256 com subchave derivada (não um hash simples do segredo, que seria
   oráculo de adivinhação para quem lê a tabela); a resposta guardada é só metadados. Mesma chave e mesmo corpo repete a resposta sem
   rotacionar duas vezes; mesma chave com outro segredo é `409 idempotency_conflict`.
6. **Privilégios.** O papel de runtime grava o texto cifrado mas só lê as colunas-chave de `credential_secrets` (`SELECT` por coluna); não
   há `DELETE` em perfis nem `UPDATE` de organização, tipo ou id. **03-T10 deve conceder `SELECT (nonce, ciphertext)` na própria
   migração** (decisão visível).
   **Preenchimento (padding).** O JSON do segredo é completado com bytes NUL até múltiplo de 64 antes de cifrar (mínimo 64), então o
   comprimento do texto cifrado revela o tamanho só até 64 bytes (o tamanho exato nunca está em resposta nenhuma). Formato inequívoco: o
   JSON nunca termina em NUL (o `seal` recusa um texto claro que termina em NUL; os valores não têm caracteres de controle), e `open`
   remove os NULs do fim.
7. **Limites herdados.** O corpo da requisição (até 32 KiB) e o `String` decodificado pelo serde passam pela memória do processo antes da
   cifra; o campo é `Zeroizing` e o texto claro a cifrar é montado em buffer com capacidade fixa e zerado, mas cópias do corpo no buffer
   do axum não são zeradas (melhor esforço, não garantia).

### Acesso (T-04, CONTRATO-OND-01 §6)

`Capability::CredentialRead` e `Capability::CredentialManage`: **somente administrador da organização e administrador global**
(acesso global sem vínculo é auditado em leituras, DEC-105). Operador e leitor recebem `403`, inclusive para os nomes (e inclusive onde a chave não está configurada: a checagem da chave vem DEPOIS da autorização, então quem não
administra recebe 403 e não 503); administrador de
outra organização recebe `404` (a organização não existe para ele) e, na própria organização, `404` para o id de um perfil alheio. Não
há grant de operador para credenciais.

### API (todas sob `/api/v1`, autenticação antes de validação, Problem Details com `errors`, `Idempotency-Key` nas mutações, `If-Match` nas que alteram recurso)

| Operação | Rota | Resultado |
|---|---|---|
| listar / criar | `GET`, `POST /organizations/{o}/credentials` | cursor por `lower(name), id`; criação `201` + ETag |
| ler / mudar metadados / excluir | `GET`, `PATCH`, `DELETE /organizations/{o}/credentials/{c}` | `PATCH` não troca tipo nem segredo; `clear_fields` limpa `description`, `username`, `expires_at_unix_seconds`; `DELETE` é lógico (`409 credential_in_use` com vínculo; destrói o texto cifrado; libera o nome) |
| trocar o segredo | `PUT /organizations/{o}/credentials/{c}/secret` | rotação (acima) |
| vínculos do ativo | `GET`, `POST /organizations/{o}/assets/{a}/credentials` | lista ordenada por `priority` (1 primeiro), desempate pela ordem de vínculo; no máximo 8 por ativo (cada tentativa falha contra um equipamento pode contar para bloqueio), sem paginação |
| prioridade / desvincular | `PATCH`, `DELETE /organizations/{o}/assets/{a}/credentials/{c}` | If-Match na revisão do vínculo |

Vínculo: referências compostas `(organization_id, id)` para ativo e perfil (nunca cruza organização); o perfil precisa existir, não estar
excluído nem vencido (`409 credential_expired`); duplicado é `409 credential_already_linked`; o ativo precisa existir na organização e,
para NOVO vínculo, não estar excluído. O administrador **lista** (`GET`) e **remove** (`DELETE`) os vínculos de um ativo excluído
logicamente, para poder liberar o perfil que ele ainda segura; o `409 credential_in_use` da exclusão do perfil traz as contagens
`linked_assets` e `deleted_linked_assets` (nunca quais ativos). O expurgo definitivo do ativo leva os vínculos. Perfil de outra organização é indistinguível de inexistente
(`400 errors.credential_id = not_found`). Corrida entre excluir o perfil e vinculá-lo: o vínculo toma trava compartilhada no perfil, a
exclusão toma trava exclusiva e confere os vínculos; gatilhos no banco recusam, independentemente do código, marcar como excluído um perfil
com vínculo e vincular perfil excluído. Vincular não habilita transporte (Telnet segue DEC-038) nem concede operação (DEC-126).

### Auditoria (DEC-105, sem segredo)

Mutações: `credential.created|updated|secret_replaced|deleted`, `asset_credential.linked|updated|unlinked` (detalhes: ids, tipo, revisões,
prioridade). Leituras só quando o administrador global age sem vínculo: `credential.listed`, `credential.read`, `asset_credential.listed`.

### Pendências para 03-T10

Entrega cifrada ao AGENT (chave de agreement X25519 do AGENT, assinatura), cofre local/externo, combinação por organização, expiração em
execução (DEC-026), rotação da `TARANTULA_CREDENTIAL_KEY` (hoje `scheme = 1` e um único segredo por perfil; trocar a chave exige
recifrar em manutenção, não implementado), concessão de leitura do texto cifrado, preenchimento de `ssh_key` com validação real do formato
da chave.

### Dívidas e observações da revisão do Sênior (03-T9)

- **B4.** Validação (400) vem antes da autorização (403) nos pedidos com corpo, como em `sites`: um leitor com corpo inválido recebe 400.
  Convenção do SERVER, não corrigida aqui; vale revisar junto com os demais recursos.
- **B5.** `ssh_key` valida só a forma (`-----BEGIN … PRIVATE KEY-----`), não faz análise real da chave nem do tipo; erros de chave inválida
  aparecem na coleta (03-T5), não no cadastro.
- **B6.** A zeragem de memória é de melhor esforço: o corpo bruto no buffer do axum e cópias internas do serde fora de `Secret` não são
  zeradas; a corrida excluir/vincular é provada por teste probabilístico (8 rodadas) sobre travas e gatilhos determinísticos.
- (Os textos originais de B4 a B6 da revisão não estavam à mão de quem os registrou: se o Sênior os redigiu de outro modo, esta lista deve
  ser conferida contra o relatório dela.)

## Diff de texto (03-T15)

Fontes: [DECISOES](../DECISOES.md) DEC-027, 105, 114 (P-01), 118, 126 (#4), 127 (P-14); [roadmap](../superpowers/plans/2026-10-22-roadmap-produto-completo.md) 3.3 (Diff). Código: [`src/diff.rs`](../../Tarantula-SERVER/src/diff.rs) (motor puro), [`src/diff_api.rs`](../../Tarantula-SERVER/src/diff_api.rs) (rota). Contrato HTTP: [`admin.openapi.yaml`](../../Tarantula-SERVER/protocol/admin.openapi.yaml), `POST /organizations/{organizationId}/diff`. **Esta etapa não toca o armazenamento de versões** (03-T12 ainda não existe): os dois textos vão no corpo. A comparação de versões e entre equipamentos (`/assets/{a}/versions[/{v}]`, `/diff` com referências) chamará a mesma função e acrescentará o contrato de referência a versões depois.

### Semântica

- **Unidade: a linha.** `\n` e `\r\n` terminam linha; um `\r` solto é conteúdo. Uma diferença só de fim de linha (CRLF×LF) **não** é mudança (`identical: true`), mas `line_endings` informa `none|lf|crlf|mixed` de cada lado. A **falta de quebra na última linha é diferença** (`"a"` × `"a\n"`): a linha sai removida/incluída e o patch leva `\ No newline at end of file`.
- **Contexto** de 0 a 100 linhas (padrão 3). Hunks na convenção do patch unificado (um lado sem linhas aponta para a linha anterior; o cabeçalho sempre traz `,n`).
- **Contadores.** `changed` (~) conta linhas **modificadas** (o par removida+incluída de um bloco substituído); `added` (+) e `removed` (−) contam só o excedente. Total incluído = `added + changed`; removido = `removed + changed`. O emparelhamento depende do alinhamento: trocar os lados preserva os totais, não necessariamente `changed`.
- **Voláteis.** `volatile_patterns` (até 64; a mesma regex do modelo, `tarantula_device_model::pattern::compile`: tempo linear, tetos de tamanho, sem lookaround/backreference, recusa casamento vazio) escolhem linhas que saem das **duas** entradas **antes** de comparar (busca em qualquer posição da linha). Números de linha, hunks, contadores e patch referem-se aos **textos filtrados**; `hidden.left/right` contam o que saiu. O patch assim gerado aplica-se ao texto filtrado, não ao original.
- **Algoritmo.** Myers (`similar`) com prazo; resultado determinístico. Os hunks e o `changed` podem diferir entre `diff(a,b)` e `diff(b,a)` quando há mais de um alinhamento mínimo.
- **Estouro é erro, nunca diff parcial.** Com o prazo vencido a `similar` devolve um diff correto porém **não mínimo**; o motor compara o relógio ao fim e responde `TooLarge(Time)` em vez de apresentá-lo como completo.
- **Saída segura.** Todo caractere de controle (inclusive tabulação), de direção, de largura zero, de formatação invisível e de "tag" vira `\u{..}` (`tarantula_device_model::printable`), no texto das linhas, no patch e nos rótulos. `display_escaped: true` avisa que o que se mostra deixou de ser byte a byte igual ao original (o patch dessas linhas é para leitura, não para `patch(1)`). O conteúdo nunca vira cabeçalho: uma linha `+++ x` sai como `++++ x`. Entrada em UTF-8 (JSON); NFC e NFD são bytes diferentes e comparam como diferentes.

### Limites

| Limite | Valor | Resposta |
|---|---|---|
| corpo da requisição | 4 MiB | `413 payload_too_large` |
| texto de cada lado | 2 MiB | `413 diff_input_too_large` |
| linhas de cada lado (antes de ocultar voláteis) | 50.000 | `413 diff_input_too_large` |
| orçamento de tempo (divisão, filtro, algoritmo) | 2 s | `422 diff_budget_exceeded` |
| contexto | 0 a 100 | `400` (`errors.context: out_of_range`) |
| padrões voláteis | 64, 512 bytes cada | `400` (`errors.volatile_patterns: too_many` ou `pattern_*`) |
| rótulos do patch | 120 caracteres | `400` (`errors.*_label: too_long`) |
| comparações simultâneas (por processo) | 4 | `429 diff_busy` |

O cálculo roda em `spawn_blocking`, com a vaga presa à tarefa (se o cliente desistir, a vaga só volta quando a tarefa termina). Os valores estão em [`diff.rs`](../../Tarantula-SERVER/src/diff.rs) e `diff_api.rs`; mudar um valor é mudar este contrato. Em compilação de depuração o algoritmo é muito mais lento: o orçamento de 2 s vale igual e estoura antes.

### Representações e autorização

- Capacidade `AssetRead` (todo membro, leitor inclusive; administrador global sem vínculo entra, DEC-105). Ordem das decisões: `401` (antes de tudo, inclusive de um corpo inválido) → organização invisível ou inexistente `404` → organização suspensa ou sem permissão `403` → só então o corpo (`400`/`413`) e a representação.
- `representation` é obrigatória: `normalized` e `sanitized` comparam. **`raw` é recusada a TODOS os papéis com `403 raw_not_allowed`** (a configuração bruta carrega segredos) até existir a permissão de P-14 (administrador da organização e global, com auditoria); valor desconhecido é `400` (`errors.representation: invalid_value`), nunca um padrão silencioso. Esta rota não sabe se o texto recebido é de fato sanitizado: quem a chamar com um texto que contenha segredos só recebe de volta os segredos que ele mesmo enviou. A garantia de que `sanitized` é sanitizada passa a ser do armazenamento de versões (03-T12), que escolherá o texto pela representação e aplicará a permissão de P-14 à bruta.
- **Auditoria (DEC-105):** só o administrador global **sem vínculo ativo** na organização gera `diff.compared` (detalhe: `representation`; nunca o texto); leituras de membro não. Pedidos recusados (`raw_not_allowed`, validação, limites) não geram evento. Sem persistência: a rota não grava nada além desse evento.

### Códigos

`raw_not_allowed` (403), `diff_input_too_large` (413), `diff_budget_exceeded` (422), `diff_busy` (429), além dos comuns (`unauthorized`, `forbidden`, `not_found`, `invalid_request`, `payload_too_large`, `database_unavailable`).

### Dependência (P-01)

| Crate | Versão | Licença | Recursos | Transitivas |
|---|---|---|---|---|
| `similar` | 2.7.0 (exata) | Apache-2.0 | `default-features = false` (sem `text`, `bytes`, `inline`, `unicode`, `serde`, `wasm32_web_time`) | nenhuma (as opcionais `bstr`, `serde`, `unicode-segmentation`, `web-time` não entram) |

A entrada nova do `Cargo.lock` é só a do `similar`. Nenhuma crate de criptografia ou rede; nenhuma licença copyleft. Já estava no cache offline (nenhum download).

### Provas

Sem banco: `cargo test -p tarantula-server --test diff` (16 testes: contexto, contadores, vazio/idêntico, CRLF×LF, quebra final, unicode, voláteis, validação dos padrões, limites exatos de bytes e linhas, prazo, entrada hostil, determinismo e a propriedade "reaplicar o patch reconstrói o lado direito" com semente fixa, contra um aplicador de patch independente que também confere o contexto e a quebra final). Com o PostgreSQL descartável (`TARANTULA_TEST_REQUIRE_DB=1`): `--test diff_api` (9 testes: 401 primeiro, papéis, 404/403, raw recusada a todos, auditoria só do global sem vínculo, opções/patch, corpo inválido sem eco, limites 413/422, 429, saída hostil). Cada proteção foi provada por mutação (desligar a regra, ver o teste falhar, restaurar): limite de bytes, de linhas, conferência do prazo, filtro de voláteis, escape, quebra final, teto do contexto, recusa do bruto, inversão da auditoria e teto de concorrência.

### Limites conhecidos

- A rota recebe os textos; não há referência a versões, IDOR de versão nem comparação entre equipamentos até a 03-T12.
- O orçamento de 2 s e as quatro vagas são constantes do código, não configuração por organização.
- A checagem do prazo do filtro de voláteis é entre linhas: uma única linha de 2 MiB com 64 padrões não é interrompida no meio (o custo é linear e limitado pelo teto de 2 MiB por lado).
- Os padrões são compilados a cada pedido (até 64, cada um dentro dos tetos de tamanho do modelo), dentro da tarefa que consome o orçamento; não há cache entre pedidos.
- `audit_read.rs` (`DETAIL_KEYS`) ainda não lista `representation`: o detalhe é gravado, mas a leitura da trilha o omite até a chave ser acrescentada.
- O linter `tools/openapi_lint.py` aponta `IDEM-01` na rota (POST autenticado sem `Idempotency-Key`): ela não muda estado e, portanto, não o exige; a regra ainda não distingue POST de leitura.
- Não há diff por palavra/caractere dentro de uma linha; o `~` é por linha.

## Política de transporte e Telnet (03-T6)

Fontes: [DECISOES](../DECISOES.md) DEC-038, 074, 113, 126 (#4); [agent-telnet.md](../desenvolvimento/agent-telnet.md). Código: [`src/transport_policy.rs`](../../Tarantula-SERVER/src/transport_policy.rs), migração [`0110_transport_policy.sql`](../../Tarantula-SERVER/migrations/0110_transport_policy.sql), AGENT `src/collector/telnet.rs`. Contrato HTTP: [`admin.openapi.yaml`](../../Tarantula-SERVER/protocol/admin.openapi.yaml).

### Regra

Telnet (sem criptografia) é **opcional e desligado por padrão** (DEC-038). Só é permitido para um ativo quando a **organização E o ativo** o habilitaram. Um só interruptor ligado, ou nenhum, bloqueia ("habilitação incompleta"). Desligar o interruptor da organização não apaga os dos ativos: ficam guardados e deixam de valer (`telnet_allowed: false`). **Habilitar o transporte não concede permissão nenhuma de operação**: coleta, terminal e mudanças continuam exigindo grant com escopo e validade (DEC-074/DEC-126 #4, `authorization::require`), confirmação e as autorizações de escrita offline (DEC-019/020/035/036).

A regra existe **num lugar**: `transport_policy::telnet_allowed(&OrganizationTransport, &AssetTransport)`; `load_for_asset`/`telnet_allowed_for` leem os dois interruptores na transação do pedido (contexto RLS definido) e **falham fechado** (ativo inexistente, excluído ou invisível = tudo desligado). O despachante de coleta (03-T13) e a montagem do pacote assinado (02-T13) **devem** chamá-las. O pacote/job entregue ao AGENT carrega `telnet_organization_enabled` e `telnet_asset_enabled` **separados** (estrutura `TransportPolicy` do AGENT; ausente = desligado) e o AGENT confere de novo antes de abrir o soquete. Nada disso foi ligado ao despacho ainda (não existe).

### Dados (migração 0110)

| Tabela | Conteúdo | Escrita |
|---|---|---|
| `organization_transport_policy` | `organization_id` (PK), `telnet_enabled`, `revision` | administradores (INSERT/UPDATE); sem DELETE |
| `asset_transport_policy` | (`organization_id`, `asset_id`) (PK, referência composta ao ativo, `ON DELETE CASCADE`), `telnet_enabled`, `revision` | idem |

- **Sem linha = padrão** (`telnet_enabled: false`, `revision: 1`); a primeira escrita cria a linha na revisão 2 e por isso cita a revisão 1 no `If-Match`. A revisão só avança de um (gatilho, vale também para o dono do schema).
- **RLS com `FORCE`.** Leitura: administrador global ou membro ativo de organização ativa (o despachante lê no contexto de quem pede; o operador precisa saber por que uma coleta foi recusada). Escrita: `tarantula.is_organization_administrator(organization_id)` (global ou administrador ativo da organização ativa). O runtime só tem `SELECT`, `INSERT` e `UPDATE` das colunas `telnet_enabled`, `revision`, `updated_at`.
- Gatilho do ativo: criar ou alterar a política de um ativo **excluído** é recusado (`23503`), com trava compartilhada no ativo. A limpeza definitiva do ativo leva a linha (cascata; testado com `purge_deleted_assets`).

### API (sob `/api/v1`; `401` antes de qualquer outra coisa; Problem Details; escrita com `Idempotency-Key` e `If-Match`)

| Operação | Rota | Quem | Resultado |
|---|---|---|---|
| ler da organização | `GET /organizations/{o}/transport-policy` | `transport_policy.read`: todo membro; administrador global sem vínculo deixa `transport_policy.read` na auditoria (DEC-105) | `{organization_id, telnet_enabled, revision}` + `ETag` |
| alterar da organização | `PUT /organizations/{o}/transport-policy` `{"telnet_enabled": bool}` | `transport_policy.manage`: **só administradores**; a autorização vem antes da leitura do corpo (um leitor com corpo inválido recebe `403`) | `200` + `ETag`; `412` revisão antiga; `409` mesma chave com outro conteúdo |
| ler do ativo | `GET /organizations/{o}/assets/{a}/transport-policy` | `transport_policy.read` | `{organization_id, asset_id, telnet_enabled, organization_telnet_enabled, telnet_allowed, revision}`; ativo excluído/de outra organização `404` |
| alterar do ativo | `PATCH /organizations/{o}/assets/{a}/transport-policy` `{"telnet_enabled": bool}` | `transport_policy.manage` | idem; um operador, mesmo com todos os grants, recebe `403` |

Corpo estrito (campo desconhecido, ausente, nulo ou não booleano: `400`; PUT sem o campo: `errors.telnet_enabled = required`). Administrador de outra organização recebe `404`; organização suspensa: `403`.

### Auditoria (DEC-105; só o booleano e a revisão)

`transport_policy.updated` (`{transport, enabled, revision}`) e `transport_policy.asset_updated` (`{transport, asset_id, enabled, revision}`), mais `transport_policy.read` e `transport_policy.asset_read` quando o administrador global lê sem vínculo. Pedido recusado não gera evento. A chave `transport` entrou na lista de detalhes visíveis de `audit_read.rs` (`DETAIL_KEYS`).

### Matriz T-04

`Capability::TransportPolicyRead` (todo papel) e `TransportPolicyManage` (administrador da organização e global); nenhuma das duas é operação (`is_operation`) nem grant concedível. As quatro rotas entram em `tests/authorization_matrix.rs` (células por papel × estado) e `GET /roles` as lista.

### Provas

`cargo test -p tarantula-server --lib transport_policy` (decisão pura, 4 combinações) e, com o PostgreSQL descartável (`TARANTULA_TEST_REQUIRE_DB=1`, dono NOSUPERUSER NOBYPASSRLS, `TARANTULA_TEST_MIGRATION_DATABASE_URL`, `TARANTULA_TEST_DATABASE_URL`), `--test transport_policy` (11 testes), `--test authorization`, `--test authorization_matrix`, `--test roles`, `--test contract`, `--test migrations_checksums`. Cada proteção foi provada por mutação (a lista consta de [agent-telnet.md](../desenvolvimento/agent-telnet.md)).

### Limites conhecidos

- Só `telnet_enabled` existe; outros transportes (SSH, REST, SNMP) não têm interruptor (estão sempre disponíveis conforme o modelo e a credencial).
- Não há interruptor em massa por site/tag e a WEB ainda não tem tela (contrato HTTP pronto).
- Desligar o interruptor não derruba sessões Telnet já abertas nem cancela trabalho já aceito (DEC-067: o trabalho aceito mantém a autorização original); a validade do pacote assinado e o encerramento são do despachante (03-T13).
- O padrão de leitura é por membro; se a organização preferir esconder a política de operadores e leitores, basta mover `TransportPolicyRead` na tabela de papéis (e a política RLS de leitura).
