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

**Requisito aberto (SNMPv3, decisão do Gerente; 03-T10):** o engine ID do agente SNMP é guardado **por ativo** no inventário/credencial (confiança no primeiro uso ou valor configurado) e uma mudança gera alerta. A descoberta de engine do USM (RFC 3414 §4) não é autenticada e a mesma credencial pode servir a vários ativos; sem a fixação por ativo o cliente só fixa o engine dentro da sessão (`SnmpClient::engine_id()`). Detalhes em `docs/desenvolvimento/agent-snmp.md`.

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

Entrega cifrada, cofre local/externo, combinação por organização, expiração em execução e a leitura do texto cifrado estão na seção
seguinte (03-T10). Seguem abertos: rotação da `TARANTULA_CREDENTIAL_KEY` (hoje `scheme = 1` e um único segredo por perfil; trocar a
chave exige recifrar em manutenção, não implementado) e preenchimento de `ssh_key` com validação real do formato da chave.

### Dívidas e observações da revisão do Sênior (03-T9)

- **B4.** Validação (400) vem antes da autorização (403) nos pedidos com corpo, como em `sites`: um leitor com corpo inválido recebe 400.
  Convenção do SERVER, não corrigida aqui; vale revisar junto com os demais recursos.
- **B5.** `ssh_key` valida só a forma (`-----BEGIN … PRIVATE KEY-----`), não faz análise real da chave nem do tipo; erros de chave inválida
  aparecem na coleta (03-T5), não no cadastro.
- **B6.** A zeragem de memória é de melhor esforço: o corpo bruto no buffer do axum e cópias internas do serde fora de `Secret` não são
  zeradas; a corrida excluir/vincular é provada por teste probabilístico (8 rodadas) sobre travas e gatilhos determinísticos.
- (Os textos originais de B4 a B6 da revisão não estavam à mão de quem os registrou: se o Sênior os redigiu de outro modo, esta lista deve
  ser conferida contra o relatório dela.)

## SSH e chaves de host (03-T5)

Escopo: transporte SSH do coletor no AGENT (`Tarantula-AGENT/src/collector/{ssh,host_keys}.rs`, migração SQLite `0008_ssh_host_keys.sql`) e o
registro das chaves de host no SERVER (`src/host_keys.rs`, migração `0100_asset_host_keys.sql`, `protocol/admin.openapi.yaml`). Detalhes, limites e
provas: [agent-ssh.md](../desenvolvimento/agent-ssh.md). Dependência nova (P-01, DEC-127): `russh` 0.63.3 com o backend `ring`.

| Ponto | Contrato |
|---|---|
| Identidade da chave | Impressão digital SHA-256 da chave pública no formato do OpenSSH (`SHA256:` + 43 caracteres base64); a chave pública não é guardada |
| Estados | `candidate` (vista, sem decisão), `approved`, `revoked` (final). No máximo uma aprovada por ativo e algoritmo; aprovar outra do mesmo algoritmo revoga a anterior na mesma transação; no máximo 8 candidatas por ativo |
| Confiança no AGENT | Só chave `approved` com a MESMA impressão digital; qualquer outra (candidata, revogada, de outro algoritmo, desconhecida) é recusada ANTES da autenticação, então a credencial nunca sai |
| Mudança | Chave diferente da aprovada (ou da candidata fixada, política `accept_first_report`) = mudança: a conexão falha, a chave nova vira candidata e há alerta (AGENT: `host_key_alerts`; SERVER: auditoria `asset_host_key.changed`) |
| Política sem chave aprovada (por ativo) | `deny` (padrão): recusa e reporta a chave vista. `accept_first_report`: guarda a primeira como candidata FIXADA e reporta; também não coleta até um administrador aprovar |
| API | `GET/POST /organizations/{o}/assets/{a}/host-keys` e `PATCH .../host-keys/{k}` (`If-Match`); `HostKeyRead`/`HostKeyManage` = somente administrador da organização e administrador global (acesso sem vínculo auditado); operador e leitor recebem `403`, administrador de outra organização `404` |
| Auditoria (sem segredo) | `asset_host_key.candidate_registered`, `.changed`, `.approved`, `.revoked`, `.replaced`, `.revoked_seen`; leitura sem vínculo: `.listed` |
| Tipos de chave | Lista canônica nos dois lados e nos CHECKs (0008 e 0100): `ssh-ed25519`, `ecdsa-sha2-nistp256\|384\|521`, `ssh-rsa`; nomes de assinatura (`rsa-sha2-512`) são recusados; a mesma impressão digital não muda de tipo |
| Chave RSA de cliente | Recusada por padrão (`allow_rsa_client_key = false`, RUSTSEC-2023-0071 na crate `rsa`, sem correção); prefira Ed25519/ECDSA. SHA-1 em assinatura RSA só no perfil `Legacy` |
| Entrega ao AGENT (requisito para 02-T13/03-T13) | O selo do SQLite do AGENT impede forjar, **não impede reverter** (linha antiga com selo válido, cópia antiga do arquivo, linhas apagadas). A entrega deve levar a `revision` da chave do SERVER para dentro do que o selo autentica (AAD) e um **piso de `revision` por ativo** que o AGENT nunca aceita rebaixar; sem isso uma chave revogada pode ser reinstalada |
| **Estado** | **O SSH ainda não é utilizável de ponta a ponta**: a entrega da chave aprovada por **pacote assinado** (com `revision` no selo e piso) está **fechada** (02-T13, revisão do Sênior incluída; ver "Pacote de operação"), mas falta o caminho gRPC próprio para o AGENT registrar candidatas e alertas (o `POST` REST é de administrador, não do AGENT) |
| Lacuna | Item (a), entrega da chave aprovada por pacote assinado: **fechado** em 02-T13. Item (b), o AGENT reportar candidatas/alertas pela sessão: **segue em 03-T13**. Até lá `pending_reports` guarda o que falta entregar e `host_keys::install` é só a porta local de laboratório |

## Entrega de credenciais, cofre do AGENT e cofre externo (03-T10)

Fontes: [DECISOES](../DECISOES.md) DEC-021, 026, 036, 079, 082, 126, 127 (P-33). Código: SERVER
[`src/credential_delivery.rs`](../../Tarantula-SERVER/src/credential_delivery.rs), migração
[`0130_credential_delivery.sql`](../../Tarantula-SERVER/migrations/0130_credential_delivery.sql), bytes canônicos em
[`crates/contracts/src/credential_bundle.rs`](../../Tarantula-SERVER/crates/contracts/src/credential_bundle.rs); AGENT `src/credential_bundle.rs`
(recebimento), `src/vault.rs` (cofre local e resolução por organização), `src/vault_external.rs` (cofre externo),
`vault_migrations/`. Provas: `tests/credential_delivery.rs` (SERVER, PostgreSQL), `tests/vault.rs`, `tests/vault_external.rs`,
`tests/credential_delivery_e2e.rs` (AGENT; SERVER real, PostgreSQL, cofre externo falso sobre TLS).

### Protocolo (1.2, aditivo; `PROTOCOL_MINOR = 2` nos dois lados)

`CredentialRequest` (AGENT→SERVER), `CredentialBundle` (SERVER→AGENT, resposta ao pedido), `CredentialAck` (AGENT→SERVER, sem resposta),
código `SESSION_ERROR_CREDENTIAL_UNAVAILABLE = 14`. Só valem numa sessão que negociou a versão menor ≥ 2; numa 1.1 o SERVER responde
"indisponível" e não emite nada. Um pedido é atendido por função Rust (`CredentialDelivery::bundle_for`), **sem endpoint HTTP**; a
sessão limita 64 pedidos por sessão (acima: `SESSION_ERROR_TEMPORARY`, tentar depois). **A recusa informa o motivo como código
fechado em `safe_message`** (`local_copy_not_authorized`, `credential_unavailable`, `credential_expired`, `not_linked`,
`binding_inactive`, `agent_not_current`, `duplicate_request`, `invalid_request`): o AGENT precisa dele para apagar uma cópia que não será mais
renovada (abaixo). Perfil de outra organização e perfil inexistente continuam respondendo igual (`credential_unavailable`).

**Política da organização (DEC-021, Revisão Sênior A1).** `credential_delivery_policy` (migração 0130): `local_copy_allowed`, padrão
**falso**; sem linha vale o padrão (revisão 1; a primeira escrita cria a linha na revisão 2). Com falso **nenhuma entrega ocorre**: a rotina
recusa `local_copy_not_authorized` (auditado). Leitura e escrita pelo administrador da organização ou global
(`Capability::CredentialPolicyManage`, `credential_policy.manage`; operador e leitor recebem 403, administrador de outra organização 404):
`GET|PUT /organizations/{o}/credential-policy` (`If-Match`, `Idempotency-Key`, corpo `{"local_copy_allowed": bool}`, Problem Details,
OpenAPI, linhas novas na matriz T-04). Auditoria `credential_policy.updated` (só o booleano e a revisão; o autor fica em `updated_by`) e
`credential_policy.read` quando o administrador global lê sem vínculo. Retirar a autorização faz o SERVER responder
`local_copy_not_authorized` e o AGENT apagar a cópia no próximo pedido.

### Criptografia

- **Chave de acordo EFÊMERA por pedido** (X25519, gerada no AGENT, só em memória, consumida ao abrir o pacote). *Desvio do briefing:* a
  `ring` 0.17 só expõe X25519 efêmero (sem importar chave privada) e nenhuma crate de acordo de chaves está no lockfile; uma chave
  persistente exigiria X25519 próprio ou crate nova. A forma efêmera dispensa registrar chave do AGENT no SERVER e dá sigilo
  prospectivo (um pacote antigo não abre mais, nem com o cofre do AGENT roubado). Custo: o SERVER só entrega a pedido do AGENT (o
  despachante pede ao AGENT que busque; a cópia local atende o período offline).
- **ECIES:** X25519 efêmero do SERVER + HKDF-SHA256 (sal `tarantula/credential-bundle/ecies/v1`, contexto = as duas chaves públicas) +
  AES-256-GCM. **AAD** = organização, perfil, pedido, AGENT de destino, revisão do segredo, emissão e validade (com prefixo de
  comprimento). **Assinatura:** Ed25519 da chave dedicada `TARANTULA_PACKAGE_SIGNING_KEY` (semente de 64 hex; independente de TOTP,
  credencial, artefato e PKI; o `serve` recusa igualdade com qualquer uma; ausente = entrega desligada, presente e inválida = não sobe)
  sobre AAD + chave pública do SERVER + chave pública do AGENT + nonce + texto cifrado, com rótulo próprio (domínio separado de futuros
  pacotes de operação). A chave pública que o AGENT confia é configuração do AGENT.
- O conteúdo cifrado é `{"v":1,"type":..,"username":..,"expires_at":..,"secret":{..}}` (o `secret` é o objeto que 03-T9 guarda).
- **Verificação no AGENT, antes de abrir ou gravar:** tamanhos → assinatura → destino (organização, perfil, pedido, AGENT) → validade
  comprovada no futuro com tempo confiável (`TrustedTime`; sem ele `time_unproven`, DEC-036) e prazo entre 1 s e 400 dias → AES-GCM → perfil
  bem formado. Só então `store`. **O instante vem de uma fonte, não de uma amostra guardada (M4):** `open`, `resolve` e `accept_into_vault` recebem um
`&dyn TimeSource` e pedem o instante na hora de CADA verificação; `GuardedTime` liga o `TrustedTimeGuard` ao produtor de amostras e aplica a
idade máxima da amostra a cada chamada (uma amostra velha deixa de provar validade). Os códigos (`bad_signature`, `wrong_destination`, `expired`, `time_unproven`, `undecryptable`,
  `stale_revision`, `malformed`, `storage_failed`) são a lista fechada do `CredentialAck`.

### SERVER (migração 0130)

`issue_credential_delivery` (SECURITY DEFINER) é o **único** caminho do processo do SERVER até o texto cifrado; autoriza e audita na mesma
chamada: identidade ativa na sessão corrente (`session_epoch`), vínculo ativo com a organização, organização ativa, perfil existente, não
excluído, não vencido, ligado a ao menos um ativo não excluído, `request_id` inédito. Validade = `min(agora + máximo, vencimento do perfil)`
(máximo padrão 90 dias, provisório; `with_max_validity_seconds`). *Desvio da nota do 03-T9:* não há `SELECT (nonce, ciphertext)` para o
runtime (a rotina definer é mais estreita: o runtime continua sem ler a coluna; teste prova). O acordo X25519/HKDF é feito **antes** de qualquer chamada ao banco (M1): chave de ordem baixa ou
inválida é `InvalidRequest` e não consome `request_id`, não grava entrega nem auditoria. `credential_deliveries` (só dono) registra
quem recebeu qual revisão e até quando; `record_credential_delivery_ack` aceita a confirmação uma vez, só do AGENT destinatário.
Auditoria sem ator (DEC-105): `credential.delivered`, `credential.delivery_refused` (com o motivo), `credential.delivery_acked`,
`credential.delivery_rejected_by_agent`; detalhes são ids, revisão, validade e código, nunca segredo. Uma recusa é gravada sob a
organização pedida **somente se o AGENT está vinculado a ela**; caso contrário (outra organização, vínculo inativo) sem organização
(L2: nada de um AGENT é escrito na trilha de uma organização que não é a dele). A auditoria e o livro-razão são evidência de melhor
esforço escrita pelo próprio runtime do SERVER: **não resistem a rollback ou reescrita por esse mesmo runtime** (M3).

### Cofre local do AGENT (`vault.sqlite`)

Um arquivo por organização, ao lado do spool (`<estado>/<organização>/vault.sqlite`), com migrações próprias em `vault_migrations/`
(*desvio:* não usa a numeração de `migrations/` do spool, para não colidir com outras trilhas nem editar o spool). AES-256-GCM com
subchave HKDF da chave da organização do `MasterKeyProvider` (distinta da do spool). Tipo, usuário e segredo só existem dentro do texto
cifrado; `credential_id`, `revision` e `valid_until` ficam em claro e entram na AAD da entrada (editar um deles, trocar o texto cifrado
entre perfis ou truncá-lo faz a entrada deixar de abrir). Uma prova de chave (`vault_meta`) faz uma cópia do arquivo sem a chave
(ou copiada para outra organização) falhar ao abrir. A escrita é um único `INSERT .. ON CONFLICT .. WHERE`: só vale
`(revisão, `issued_at`)` estritamente maior, onde `issued_at` é a emissão pelo SERVER (guardada e na AAD): **o pacote mais novo prevalece,
inclusive para ENCURTAR a validade** (M2); regressão ou repetição é `Stale`. `LocalVault::remove` e `apply_refusal` apagam a cópia quando o
SERVER recusa, sem permissão de retentar, por `credential_unavailable`, `credential_expired`, `not_linked` ou `local_copy_not_authorized`
(outros motivos, ou recusa retentável, não tocam a cópia): a cópia não é usada até vencer e, no escopo `Organization`, uma entrada morta
não mantém a organização suspensa para sempre.

### Modos por organização e expiração (`CredentialSource`)

| Modo | Fontes existentes | Comportamento |
|---|---|---|
| `LocalOnly` | só a cópia local | lê o cofre local |
| `ExternalOnly` | só o cofre externo | **não existe cópia local** (o construtor recusa as duas); externo fora do ar bloqueia a operação |
| `Combined` | os dois | externo primeiro; cópia local só se o externo está **inacessível** (rede, TLS, prazo, 5xx/429). 401/403/404/corpo inválido do cofre **não** caem para a cópia: a revogação no cofre vale |

Escolher `Combined` é a autorização explícita da cópia local (DEC-021). Credencial vencida **nunca** sai de `resolve`; o motivo é
`CredentialUnavailable::code()` (`credential_expired`, `credential_time_unproven`, `organization_credentials_suspended`,
`credential_not_found`, `external_vault_unreachable|denied|invalid`, `local_vault_failure`), que o chamador grava ao suspender a
operação (resultados já coletados não são tocados). `ExpirationScope::AffectedOperations` (padrão) suspende só o perfil vencido;
`Organization` suspende toda leitura **local** da organização enquanto houver cópia local vencida sem renovação (a renovação volta tudo).
A validade só é "comprovada" quando o intervalo inteiro do tempo confiável está antes de `valid_until`; no limite ou sem tempo é
`TimeUnproven`.

### Cofre externo (`vault_external.rs`, P-33)

KV v2 somente leitura: `GET /v1/<mount>/data/<prefixo>/<organização>/<perfil>`, cabeçalho `X-Vault-Token`. TLS só com a CA configurada
(nome e validade conferidos), HTTP/1.1 próprio, prazos de conexão (5 s) e total (10 s, 1–60 s configurável), cabeçalho ≤ 16 KiB, corpo ≤ 64 KiB,
sem redirecionamento, só `application/json`, `Transfer-Encoding` só `chunked` bem formado. O caminho é montado de segmentos com alfabeto
fechado (`[A-Za-z0-9._-]`, sem `.`/`..`; o id do perfil sem `.`). Token em arquivo absoluto, regular, sem symlink, ≤ 512 bytes, modo sem
acesso a grupo/outros (Unix), relido a cada pedido (rotação). Dados do segredo: `type`, `username`, `expires_at` (segundos Unix, texto,
opcional; vencido = nunca usado) e os campos do tipo, **todos texto**.

### Limites e itens abertos (03-T10)

- **Limite assumido (M3).** Um runtime do SERVER comprometido que detenha a chave de credenciais e a de assinatura e apresente um `agent_id`
  e `session_epoch` válidos obtém os segredos das organizações às quais esse AGENT está vinculado e ativo; a auditoria dele não prova o
  contrário.
- **Menor privilégio dentro da organização (dívida de produto).** Hoje qualquer perfil vinculado a algum ativo vivo da organização é
  entregável a qualquer AGENT vinculado a ela: não existe relação AGENT↔ativo geral. O alvo é entregar só os perfis dos ativos atendidos
  pelo AGENT (03-T13 / atribuição de ativos a AGENTs).
- **Ativação bloqueada até a multiplexação.** `request_credential` abre sessão própria (como a renovação) e, pela DEC-124, substitui a
  sessão de sincronização aberta. Não foi multiplexado no fluxo compartilhado nesta rodada: **não ligar o pedido no supervisor** antes de
  fazê-lo (pedir `CredentialRequest` no mesmo stream do `sync_stores`) ou aceitar `SESSION_ERROR_SUPERSEDED` repetível.
- **L3 (dívidas).** Não há limite por AGENT nem janela de tempo (só 64 pedidos por sessão; sessões são ilimitadas e cada recusa grava
  auditoria); `credential_deliveries` e as linhas `credential.delivery*` não têm retenção definida.
- **L4/L5.** O token do cofre externo no Windows não tem checagem de ACL; o host do cofre externo aceita só nome DNS ou IPv4
  (literal IPv6 é recusado na configuração, o cabeçalho `Host` não leva colchetes).
- **Sessão única por identidade (DEC-124).** `AgentSyncClient::request_credential` abre uma sessão própria (como a renovação) e por isso
  substitui uma sessão de sincronização aberta; a integração no supervisor deve fazer o pedido no fluxo da sessão compartilhada ou
  tolerar o `SESSION_ERROR_SUPERSEDED` repetível.
- **Política da organização** (modo, escopo de expiração, endereço/CA/token do cofre externo) é construída pelo chamador (`CredentialSource::new`);
  **não há** armazenamento no SERVER, API/WEB de administração, entrega assinada da política nem ligação no `config.toml` do AGENT.
  A chave pública de assinatura do SERVER também ainda não está no `config.toml`.
- **Quando pedir.** Nada agenda renovação: o despachante (03-T13) ou o supervisor deve pedir antes de `valid_until` (a cópia expira de
  verdade). Excluir/desvincular um perfil no SERVER só apaga a cópia do AGENT quando ele pedir de novo e receber a recusa (`apply_refusal`);
  até lá a cópia vale até o seu `valid_until`.
- **Reversão do arquivo.** Restaurar uma cópia antiga de `vault.sqlite` com a mesma chave devolve revisões antigas (sem contador monotônico
  fora do arquivo). `credential_deliveries` não tem retenção definida.
- **Windows:** o arquivo de token do cofre externo não tem verificação de ACL (só modo Unix); proteger por ACL do diretório de instalação.
- **SNMPv3 (requisito aberto de 03-T9):** engine ID por ativo, com alerta de mudança, **não** foi tratado aqui (exige campo de inventário).
- Rotação da `TARANTULA_PACKAGE_SIGNING_KEY` e a confiança do AGENT em mais de uma chave pública não existem (uma chave por instalação).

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

## Mensageria e jobs (03-T2)

Fontes: DEC-023 (NATS JetStream), DEC-070/071 (suspensão e aceite), DEC-082 (evento ≤ 64 KiB), DEC-127 (`async-nats`), T-07/T-08 do roadmap. Código: [`src/bus.rs`](../../Tarantula-SERVER/src/bus.rs), [`src/outbox.rs`](../../Tarantula-SERVER/src/outbox.rs), [`src/jobs.rs`](../../Tarantula-SERVER/src/jobs.rs); migrações [`0090_outbox_inbox.sql`](../../Tarantula-SERVER/migrations/0090_outbox_inbox.sql) e [`0091_jobs.sql`](../../Tarantula-SERVER/migrations/0091_jobs.sql). **Não há endpoint HTTP de jobs** (03-T13) e **nenhum dispatcher/consumidor de produção**: esta tarefa entrega o mecanismo e a API Rust interna.

### Configuração (ambiente; nada disto é registrado em log)

| Variável | Efeito |
|---|---|
| `TARANTULA_NATS_URL` | Ausente: o SERVER sobe com `messaging: unavailable` e o trabalho aceito fica pendente. Presente e inválida: o serviço **não sobe**. Formato `nats://host[:porta]` ou `tls://host[:porta]`; sem credenciais, caminho ou consulta na URL; `nats://` (texto claro) só para loopback, outro host exige `tls://`. |
| `TARANTULA_NATS_USER` + `TARANTULA_NATS_PASSWORD_FILE` | Usuário e arquivo com a senha (uma linha). Incompleto: o serviço não sobe. |
| `TARANTULA_NATS_TOKEN_FILE` | Arquivo com o token. Exclusivo com o usuário/senha. |
| `TARANTULA_NATS_CA_FILE` | CA adicional (PEM) para `tls://`. |

**Conta do broker (M4).** A conta NATS do SERVER é **exclusiva dele**: só o SERVER publica em `tarantula.events.>` (e, no futuro, só ele e os consumidores do SERVER leem). Nenhum AGENT, WEB ou ferramenta recebe permissão de publicação nesse prefixo; o AGENT fala com o SERVER por gRPC/mTLS, não pelo NATS. `nats://` em loopback **sem credencial é só para laboratório**: em produção o broker exige usuário/senha ou token (e `tls://`/CA fora do loopback, que o SERVER já impõe). **Dívida:** o SERVER ainda aceita loopback sem credencial em produção; exigir credencial também em loopback é decisão/ajuste futuro.

Arquivo de credencial ilegível, vazio, com controle ou > 1024 caracteres: falha fechada. Arquivos `.creds`/NKey **não são suportados** (exigiriam a crate `nkeys` → `ed25519-dalek`, criptografia nova; voltaria ao responsável). O cliente conecta em segundo plano (`retry_on_initial_connect`): o SERVER sobe e serve com o broker fora, e a entrega retoma sozinha.

### Stream e mensagem

Um stream `TARANTULA_EVENTS` (`File`, 1 réplica, retenção por limites, `discard = new`: stream cheio **recusa** em vez de descartar o antigo, e o evento continua pendente) com subjects `tarantula.events.<organização>.<tipo.do.evento>`. Padrões **provisórios, a medir** (DEC-015: não há estimativa de volume; DEC-127: padrões provisórios configuráveis): 5 GiB, 30 dias, mensagem ≤ 128 KiB, janela de duplicatas de 2 h; nenhum deles é capacidade apresentada. **Stream cheio** (`discard = new`): o broker recusa, o publicador classifica `stream_full` (código do erro de limite do JetStream), o evento fica **pendente** com esse código em `last_error` e a readiness fica `degraded` com `messaging_reason: "stream_full"`. A configuração de um stream que já existe **não é reescrita**, mas é **conferida**: retenção por limites, `discard = new`, janela de duplicatas de 2 h, armazenamento em arquivo e subjects `<prefixo>.>`; qualquer diferença → `stream_misconfigured` (nada é publicado nem consumido nele; readiness `degraded`). Tamanho/idade não entram na conferência (são o que o operador ajusta). O cliente nunca desiste de reconectar (`max_reconnects(None)` fixado explicitamente; o padrão da biblioteca já é ilimitado). A organização do subject (escrito pelo broker) é a que o consumidor usa, nunca um campo do payload.

`Nats-Msg-Id` = `<organização>:<dedupe_key>`: **qualificado**, para que duas organizações com a mesma chave não se suprimam na janela do broker. O consumidor recusa (termina e registra sem o payload) mensagem cujo id não comece pela organização do subject.

### Outbox

`outbox::enqueue(tx, NewEvent)` roda **na transação do domínio e da auditoria**: rollback do domínio não deixa evento; commit o torna durável mesmo com o broker fora. Mesma `(organização, dedupe_key)` é um evento só (`Enqueued::Duplicate`, sem reescrever o primeiro). `event_type`: 1 a 4 tokens `[a-z][a-z0-9_]*` (entra no subject); payload ≤ 64 KiB **na forma em que é enviado** (o `jsonb::text` é um pouco maior que o JSON compacto; a restrição do banco `outbox_payload_size` é a autoridade → `EnqueueError::PayloadTooLarge`). O payload leva identificadores, nunca segredo.

O runtime só tem `SELECT`/`INSERT` (RLS por organização, `FORCE`); **não** tem `UPDATE`/`DELETE`. O publicador, que atravessa organizações, usa rotinas `SECURITY DEFINER` (`outbox_claim`, `outbox_mark_published`, `outbox_mark_retry`, `outbox_purge_published`) admitidas por uma política "dono da tabela" (padrão de `credential_key_check`); o gatilho `outbox_guard` congela identidade e payload, impede alterar o publicado e apagar o pendente.

`Publisher` (tarefa tokio iniciada por `serve` quando há broker): checa a conexão e o stream; **reivindica** um lote (arrenda por 60 s: dois publicadores não pegam o mesmo; um que morre devolve os eventos ao vencer o prazo); envia todos e só então espera os acks; **marca publicado só após o ack**. Falha: motivo em **código** (`broker_unreachable`, `ack_timeout`, `stream_unavailable`, `broker_busy`, `payload_too_large`, `publish_rejected`; nunca o texto do driver), reagendamento com backoff exponencial (1 s base, teto 300 s, jitter 50–100 %, arredondado para cima em segundos) e o evento **continua pendente** (nunca "falho"; DEC-071). Sem conexão não reivindica (não gasta tentativas). Entrega **pelo menos uma vez**: queda entre o ack e a marcação republica, e o broker (janela) e o inbox absorvem. **Ordem não é garantida** entre retentativas: consumidores usam revisão/`attempt`/`fencing_token` do payload, não a ordem de chegada. As marcações (`outbox_mark_published`, `outbox_mark_retry`) **nomeiam a tentativa** recebida na reivindicação e só alteram a linha se `attempts` ainda for esse número: um publicador cujo lease foi retomado por outro erra sem dano. **Limite conhecido:** qualquer chamador das rotinas ainda pode marcar uma linha que não reivindicou, desde que acerte a tentativa; um runtime comprometido pode, portanto, marcar eventos como publicados. Um papel `tarantula_publisher` separado (só ele com `EXECUTE` nas rotinas do outbox) fica como dívida/decisão futura. Manutenção horária: apaga publicados com mais de 7 dias e linhas de inbox com mais de 35 dias; **o piso de 35 dias está na própria rotina SQL** (`inbox_purge` recusa menos), acima da retenção de 30 dias do stream.

### Inbox e consumidor

`inbox(consumidor, message_id)` + efeito **na mesma transação** (`outbox::apply`): reentrega ou duplicata concorrente produz um efeito (`Applied::Duplicate`); falha do handler desfaz a linha e o efeito. O handler roda com o contexto da organização da mensagem, de modo que a RLS limita o que ele toca. `run_consumer` usa consumidor durável, `ack` explícito e **sem limite no broker** (`max_deliver = -1`): o limite de poison é nosso (5 entregas por padrão). Falha antes do limite: `nak` com atraso exponencial; na entrega-limite: linha `failed` com **motivo em código**, evento de auditoria `messaging.message_failed` (ator nulo, admitido por uma política de auditoria de sistema restrita a **duas** ações — `messaging.message_failed` com resultado `failed` e `job.uncertain` com `completed` — na organização do contexto; qualquer ação de pessoa, como `job.accepted`/`job.cancelled`/`job.resolved`, exige o ator) e `term`. Só falha do **handler** conta para poison; banco fora ou erro de infraestrutura volta para a fila. Mensagem de organização inexistente é terminada e registrada sem payload (nada a atribuir).

### Jobs (T-08)

```text
accepted → dispatched → running → completed | failed | uncertain | cancelled
```

Transições legais (13): accepted→{dispatched, cancelled}; dispatched→{running, failed, cancelled}; running→{completed, failed, uncertain, cancelled}; uncertain→{completed, failed, cancelled, accepted}. Qualquer outra é recusada **no código** (condições do `UPDATE`) **e no banco** (`jobs_guard`, também para SQL direto como runtime e para o dono). Estados finais são congelados.

API interna (`jobs::*`, sempre com a transação já no contexto da organização; **não autoriza**: quem chama decide):

| Função | Efeito |
|---|---|
| `accept` | Exige `&Granted` (testemunha de que o chamador passou por `authorization::require`; `Granted::by(&Access)`). Linha durável + auditoria `job.accepted` + evento `job.accepted`, numa transação; devolve o **recibo** (`job_id`, `accepted_at`). Não lê o estado da organização: suspender depois não cancela (DEC-070/071). |
| `dispatch` | `accepted` (ou `dispatched` com lease vencido) → `dispatched`; `fencing_token` + 1; lease de 1 a 3600 s. |
| `start` | Exige token atual, titular e lease **vivo**, sem cancelamento pedido. **Deve suceder antes de tocar o equipamento**: assim um despacho vencido pode ir a outro trabalhador. |
| `progress` | 0–100, nunca para trás; renova o lease. |
| `complete` / `fail` | Códigos curtos (`[a-z][a-z0-9_]{0,47}`), nunca saída do equipamento. `fail` também vale antes do `start`. |
| `mark_uncertain` | O titular não sabe se a ação teve efeito (`running` → `uncertain`). |
| `mark_uncertain_expired` | Supervisor: `running` com lease vencido → `uncertain` (auditoria de sistema). |
| `cancel` | Imediato em `accepted` ou despacho vencido; senão só **pede** (`cancel_requested_at`) e o titular fecha com `confirm_cancel`. Repetir o pedido é inócuo; `uncertain` e finais são recusados. |
| `resolve_uncertain` | **Única** saída de `uncertain`: `Completed`, `Failed`, `Cancelled` ou `Retry` (volta a `accepted`, `attempt` + 1), com nota e `resolved_by` = usuário do contexto (o banco confere). Também exige `&Granted`. `Retry` é recusado se houve pedido de cancelamento **e antes de `retry_not_before`** (o fim do lease sob o qual o job rodava: o titular anterior pode ainda estar agindo; `uncertain_since`/`retry_not_before` gravados pelo banco). Ao reiniciar a tentativa a linha limpa `resolved_by`/`resolved_at`/`resolution_note` (a decisão fica na auditoria `job.resolved`). |

Renovação de lease por SQL direto: o lease só muda com **token novo** (`dispatch`) ou, em `running` com lease **vivo**, para no máximo agora + 3600 s; despacho, lease vencido ou prazo maior são recusados pelo gatilho. O requisito `requested_by` é fixado por política restritiva: nulo ou o próprio usuário do contexto.

#### Autofencing do AGENT (contrato OBRIGATÓRIO)

O fencing do banco só protege o que passa pelo banco; o que o AGENT já está fazendo no equipamento ele mesmo precisa parar. O AGENT (03-T4+) **deve**: (1) chamar `start` e só tocar o equipamento depois de aceito; (2) manter o prazo do lease por um relógio **monotônico local** (nunca pelo relógio de parede) e **abortar** a execução quando `lease − margem` passar sem renovação aceita (`progress` com o mesmo token); (3) tratar token velho ou `StaleLease` como ordem de parar; (4) ao abortar sem saber o resultado, reportar `mark_uncertain`. A margem cobre a latência da renovação e o desvio entre relógios e é configuração do AGENT (padrão a definir com medição). Sem isto o `uncertain` + `retry_not_before` não impede dois executores ao mesmo tempo: eles só garantem que o SERVER não despacha antes do fim do lease.

Fencing: cada chamada do trabalhador leva `(titular, token)`; token ou titular velhos → `StaleLease`; o token só cresce (também entre tentativas), de um em um, só por `dispatch`. Cada transição emite um evento (`job.accepted|dispatched|started|completed|failed|uncertain|cancel_requested|cancelled|resolved`) na mesma transação, com chave `<job>:<evento>:<tentativa>:<token>`. O estado `incerto` nunca é repetido às cegas: nada o despacha, e o banco recusa outra saída.

### Readiness

`/healthz/ready` ganha `messaging`: `ok` (conectado e o último ciclo do publicador funcionou), `degraded` (configurado, mas broker fora ou publicação falhando: o trabalho fica pendente) ou `unavailable` (sem broker configurado). É uma capacidade, não um portão: `status` continua `ready` com o banco no ar. Quando `degraded` e o publicador sabe o motivo, `messaging_reason` traz **um código estático** (`stream_full`, `stream_misconfigured`, `stream_unavailable`, `broker_unreachable`, `ack_timeout`, `broker_busy`, `publish_rejected`, `database_unavailable`); nenhum campo traz endereço. A **idade do evento pendente mais antigo** na readiness fica como dívida (B5).

### Relatório de dependências (P-01, DEC-127)

`async-nats` **0.50.0** (exata; Apache-2.0; ~376 KB), `default-features = false`, features `ring` e `jetstream`. Sem `nkeys` (evita `ed25519-dalek`), `websockets`, `object-store`, `kv`, `nuid`, `service`. Novas no grafo compilado: `portable-atomic` 1.15.0 (Apache-2.0 OR MIT), `serde_nanos` 0.1.4 (MIT OR Apache-2.0), `serde_repr` 0.1.21 (MIT OR Apache-2.0), `tryhard` 0.5.2 (MIT OR Apache-2.0); o resto (`rustls`, `ring`, `tokio-rustls`, `rustls-webpki`, `rustls-native-certs`, `tokio`, `regex`, `time`, `rand`…) já estava no lockfile. Entradas só no `Cargo.lock`, **sem compilar** (inativas): `tokio-websockets` 0.10.1 (MIT) e `webpki-roots` 0.26.11 (CDLA-Permissive-2.0, a mesma licença do `webpki-roots` 1.0.9 já em uso). Nenhuma crate de criptografia nova; nenhuma licença copyleft.

### Provas

Com o PostgreSQL descartável (`TARANTULA_TEST_REQUIRE_DB=1`) e um NATS descartável em loopback (`TARANTULA_TEST_NATS_URL`; o teste de queda também precisa de `TARANTULA_TEST_NATS_CONTAINER`): `--test outbox` (25 testes: transacionalidade, dedupe e tenants, limite de 64 KiB também na forma armazenada, runtime sem UPDATE/DELETE e isolado, congelamento, publicação e marcação só após ack, dedupe do broker, dois publicadores sem repetir, falha → reagendamento com código → recuperação, laço e parada, broker inalcançável sem vazar segredo, **queda do broker com trabalho pendente → retomada após `start`, também com o publicador reiniciado com o broker fora**, readiness, inbox: um efeito com duplicata e concorrência, rollback do handler, isolamento, poison registrado e auditado, consumidor ponta a ponta) e `--test jobs` (16 testes: aceite atômico, validação, ciclo e eventos, as 13 arestas legais, **todas as não legais recusadas por SQL direto como runtime**, fencing com dois trabalhadores, incerto só por resolução atribuída, cancelamento, suspensão da organização, IDOR entre organizações, runtime sem forjar estado/token/lease). Revisão do Sênior (A1–A3, M1–M3, B1/B4/B7/B8): auditoria de ator nulo só para as duas ações, piso de 35 dias do inbox, `requested_by` forjado, marcações com tentativa velha, retry só após o lease, renovação de lease limitada, `stream_full` com a readiness, stream existente diferente, `Event` sem payload no `Debug`. Mutações provadas (desligar a proteção, ver o teste falhar, restaurar), além das listadas abaixo: política de auditoria ampliada, política restritiva de `requested_by`, piso do `inbox_purge`, as duas marcações sem a tentativa, `retry_not_before`, limite de renovação do lease, conferência do stream existente, classificação `stream_full`, marcação do publicador sem a tentativa. As anteriores: `jobs_guard`, política `jobs_scope`, `GRANT INSERT (state, fencing_token)`, `outbox_guard`, `GRANT UPDATE` no outbox, políticas `outbox_scope`/`inbox_scope`, `inbox_message_of_organization`, `outbox_payload_size`, detecção de duplicata do inbox, id da mensagem sem a organização, marcação sem esperar o ack, `fencing_token`/titular fora do `WHERE` e arredondamento do backoff.

### Limites conhecidos e dívidas

- **Não testado**: autenticação do broker (usuário/senha/token) e `tls://` contra um servidor real (só a validação da configuração é testada); `serve` ponta a ponta com `TARANTULA_NATS_URL` (a fiação em `main.rs` foi compilada, não executada); dois SERVERs reais sobre o mesmo banco.
- Nenhum **dispatcher** liga o job `accepted` ao evento publicado nem ao AGENT: `dispatch` é chamado por quem vier (03-T4+/T13). O supervisor que varre leases vencidos (`mark_uncertain_expired`) também não existe ainda.
- A API de jobs **não autoriza** (`authorization::require`, grants de DEC-126.4): o endpoint da 03-T13 precisa exigir a permissão e o contexto de organização/usuário antes de chamá-la.
- `get_or_create_stream` não reescreve a configuração de um stream existente; a mudança de limites exige rotina de manutenção.
- Linhas `failed` do inbox e os eventos publicados não têm leitura/limpeza por interface; a limpeza é automática (7/35 dias) e sem configuração por organização.
- A senha/token é copiada para `String` comuns quando entregue ao cliente (`async-nats` não aceita `Zeroizing`); o arquivo lido fica em `Zeroizing` até esse ponto.
- Dívidas da revisão: papel `tarantula_publisher` separado (M1); credencial obrigatória também em loopback na produção (M4); idade do pendente mais antigo na readiness (B5); autofencing do AGENT é contrato, ainda sem implementação (M2a); `Granted` é testemunha de revisão (um `Access` pode ser montado à mão), não prova.
- O ciclo do publicador mantém o lote inteiro em memória (até 50 eventos de 64 KiB por ciclo, padrão).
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

## Artefatos de configuração (03-T11)

Código: [`protocol/artifact.proto`](../../Tarantula-SERVER/protocol/artifact.proto) (binding e selo `GENERATED_ARTIFACT.sha256` gerados por `tools/gen-proto.py`), [`src/artifact_store.rs`](../../Tarantula-SERVER/src/artifact_store.rs) (backend local), [`src/artifact_service.rs`](../../Tarantula-SERVER/src/artifact_service.rs) (tickets, gRPC, leitura, órfãos), migração [`0120_config_artifacts.sql`](../../Tarantula-SERVER/migrations/0120_config_artifacts.sql); AGENT: [`src/artifact_store.rs`](../../Tarantula-AGENT/src/artifact_store.rs), [`src/artifacts.rs`](../../Tarantula-AGENT/src/artifacts.rs), migração `0009_artifacts.sql`. Decisões: DEC-023/044 (armazenamento local por padrão, S3 opcional), DEC-025 (nunca descartar pendência), DEC-082 (artefatos maiores que um evento), DEC-127 P-14.

**Estado.** Implementado e provado em Windows 11 (PostgreSQL do laboratório, mTLS real) e, para os caminhos Unix e o ENOSPC físico, em contêiner Linux (Podman). **Não** há endpoint HTTP de conteúdo, nem emissão de ticket disparada por job (03-T10/T13 chamam `issue_ticket`), nem backend S3 (03-T18: só a interface), nem política de retenção central (03-T14).

### Canal

Upload é um RPC de cliente-streaming de um serviço **separado** (`tarantula.artifact.v1.ArtifactService`), no **mesmo listener mTLS** do stream de controle e com a **mesma resolução de identidade** (impressão digital da folha de cliente → identidade ativa do modo de PKI da instalação, `agents::client_certificate_hash`), mas em chamada própria: não toma o `session_epoch` (`authenticate_artifact_agent` é só leitura) e não compete com heartbeats/recibos. Difere da "HTTPS separada" da ARQUITETURA apenas na sintaxe (registrado no roadmap 3.3). `agent_session.proto` não conhece artefatos.

| RPC | Faz |
|---|---|
| `Resume(organization_id, ticket)` | Onde o staging **durável** do SERVER está (`next_block`, bytes, bloco do ticket, hash e tamanho esperados) ou, se já houve commit, o recibo. |
| `Upload(stream)` | `UploadOpen`, depois `UploadBlock{index, data, sha256}` em ordem a partir de `next_block`, depois `UploadFinalize{total_blocks, total_size, sha256}`. Uma resposta só: `UploadCommitted` ou `UploadRejected`. |
| `Status(organization_id, ticket)` | Estado central do ticket (`ISSUED`, `COMMITTED`, `EXPIRED`, `FAILED`) sem tocar no staging. |

Toda recusa é um `UploadRejected{code, retryable, safe_message, next_block}` tipado: `TICKET_INVALID` (desconhecido, vencido, usado, de outro AGENT ou outra organização: **uma resposta só**, sem oráculo), `OUT_OF_ORDER` (com `next_block`), `BLOCK_CORRUPT`, `TOO_LARGE`, `HASH_MISMATCH`, `STORAGE_FULL`, `TEMPORARY`, `IN_PROGRESS`, `MALFORMED`. Falta de autenticação mTLS é `UNAUTHENTICATED` do gRPC. Mensagem máxima 2 MiB; bloco 4 KiB a 1 MiB (padrão 256 KiB, fixado no ticket); teto por artefato **64 MiB provisório** (`ArtifactConfig::max_artifact_bytes`, `TARANTULA_ARTIFACT_MAX_BYTES`); um stream parado por 60 s perde a trava do ticket.

### Ticket

Emitido pelo SERVER (`artifact_service::issue_ticket`, API Rust interna; sem rota HTTP) para **uma** organização **ativa** (suspensa: `PTA01`, DEC-067 — trabalho novo), **um** AGENT (identidade com vínculo ativo), um ativo opcional (existente e não excluído na organização), uma representação (`raw`, `normalized`, `sanitized`) e o conteúdo esperado (SHA-256 e tamanho, `1..=teto`). Validade de 60 s a 7 dias (padrão 24 h; um ticket vencido não sobe nem faz commit; novo ticket é pedido ao SERVER). O segredo (32 bytes aleatórios) vai ao AGENT; o banco guarda só o SHA-256. A busca exige AGENT **e** organização iguais às do ticket. O `artifact_id` definitivo nasce com o ticket (entra no AAD de cada bloco). Se o mesmo conteúdo já está comitado para o mesmo ativo/organização/representação, o ticket nasce **já comitado** apontando para ele (`already_committed`), sem upload. Hash final divergente conta uma tentativa (a quinta falha o ticket); se a contagem falha por erro do **banco**, a resposta é `TEMPORARY` retentável, nunca uma falha definitiva do conteúdo. **Ticket já emitido antes da suspensão da organização continua podendo `Resume`/`Upload`/commit**: é trabalho aceito (DEC-070/071) e vale a autorização e a validade originais; só a emissão olha o status da organização.

### Etapas e o commit

`staging` (blocos verificados e sincronizados um a um) → `validado` (todos autenticam e o SHA-256 final confere com o **ticket**, não com o que o AGENT declara) → `finalizado` (renome atômico para o destino) → `commit` (`commit_artifact_upload`, uma transação SQL: dedupe, `config_artifacts`, ticket `committed`). **Só o commit** produz `UploadCommitted`; o AGENT só então marca o artefato `committed` (`ArtifactStore::confirm`, que confere hash e tamanho do recibo) e libera a purga local. O AGENT também recusa, antes de sair da máquina, um ticket cuja organização não é a do artefato. Queda entre o renome e o commit: o arquivo final existe, o ticket continua aberto e repetir `Finalize` refaz só o commit; finalização duplicada devolve o **mesmo** recibo. Bloco duplicado com o mesmo conteúdo é idempotente; com conteúdo diferente, `BLOCK_CORRUPT`.

### Armazenamento local do SERVER (padrão, DEC-044)

Subpasta `config` de `TARANTULA_ARTIFACT_DIR`: `staging/<ticket>.part` e `blobs/<sha256 da organização>/<artefato>.tab`. Cada bloco é um registro AES-256-GCM, nonce aleatório; chave por artefato = HKDF-SHA-256(`TARANTULA_ARTIFACT_KEY`, organização, artefato); AAD = organização, artefato, tamanho total, tamanho do bloco e índice. Mover o arquivo, trocar de organização, reordenar blocos ou abrir sem a chave não autentica. A posição confirmada é derivada do arquivo (cauda incompleta ou que não autentica é cortada); um escritor por ticket (trava exclusiva do SO; o segundo recebe `IN_PROGRESS`). **Raiz privada** (02-T18 para este armazenamento), verificada para a raiz **e para toda pasta que já exista** (`staging`, `blobs`, uma por organização): Unix recusa modo com acesso a grupo/outros; Windows lê a DACL e o **dono** reais (FFI mínima, sem crate nova) e recusa escrita para Everyone, `BUILTIN\Users`, Authenticated Users, INTERACTIVE, ANONYMOUS LOGON, `BUILTIN\Guests` e NETWORK, ACE de permissão de tipo que não sabemos ler (composto, de objeto, desconhecido), DACL nula, ACL malformada ou um desses grupos como dono (o dono reescreve a DACL). Durabilidade: **sem `fsync` por bloco** (custava dezenas de ms por bloco de 256 KiB sem comprar segurança): o `sync_all` do artefato inteiro acontece em `finalize`, antes do renome (Unix também sincroniza o diretório; no Windows o renome usa `MOVEFILE_WRITE_THROUGH`). Se o SO cair no meio, a recuperação reautentica o prefixo do staging e corta o que não autentica; o que se perdeu o AGENT reenvia, porque guarda a cópia até o commit. Disco cheio (`ENOSPC`/cota) é `STORAGE_FULL` retentável: nada é confirmado e o AGENT mantém a cópia. `LocalBackend` implementa `ArtifactBackend` (interface síncrona; o serviço executa `open_upload`/`put_block`/`validate`/`finalize`/`discard` em `spawn_blocking`, fora das threads do runtime, para não atrasar heartbeats e recibos; um backend S3 decidirá a sua adaptação, 03-T18). A remoção do staging descartado acontece com a trava ainda aberta.

### Banco (migração 0120)

`config_artifacts` (organização, ativo opcional, representação, SHA-256, tamanho, estado `committed|purged`, `reference_count`, agente criador) e `artifact_upload_tickets`; RLS **FORCE** nas duas, com política de dono (as rotinas `SECURITY DEFINER` são os únicos escritores) e leitura de `config_artifacts` pela organização da transação; o runtime não tem INSERT/UPDATE/DELETE nem lê tickets. **Dedupe só dentro do ativo/organização/representação** (índices únicos parciais); outro ativo, outra representação e outra organização guardam cópia própria; duas emissões concorrentes do mesmo conteúdo novo terminam com **um** arquivo (a cópia perdedora é removida). Rotinas: `authenticate_artifact_agent`, `issue_artifact_ticket`, `open_artifact_ticket`, `fail_artifact_upload`, `commit_artifact_upload`, `artifact_file_is_orphan`; códigos `PTA01` (identidade/vínculo inativo), `PTA03` (ativo), `PTA11`/`PTA12` (ticket), `PTA13` (teto).

### Leitura (API Rust interna)

`artifact_service::open_artifact` autoriza com `Capability::ArtifactRead` (**sanitizada**: todo membro) e, para `raw` e `normalized` (podem ter segredos que a redação do modelo não conhece), `ArtifactReadRaw` (**administradores**, P-14); devolve o conteúdo em blocos já autenticados e confere o SHA-256 e o tamanho no fim. `OpenedArtifact.member == false` indica administrador global sem vínculo: quem expuser isso por HTTP deve auditar (DEC-105). Artefato de outra organização é indistinguível de inexistente (404).

### Órfãos

`sweep_orphans(older_than)`: staging de ticket não vivo e arquivo final sem artefato comitado nem ticket vivo, **mais velhos que** `older_than` (use o prazo máximo de ticket mais folga); nunca um staging com escritor vivo.

### AGENT

Tabela `artifacts` (`writing` → `pending` → `committed`), arquivo `artifacts/<id>.tab` ao lado do SQLite da organização: AES-256-GCM por bloco de 256 KiB (chave HKDF da chave da organização + ID local; AAD organização/artefato/tamanho/bloco/índice; o SHA-256 de cada bloco vai dentro do cifrado e o final, no SQLite), escrita em temporário sincronizado + renome durável antes de a linha virar `pending` (`recover` descarta `writing`). A guarda de disco recusa artefato **novo** com o volume pausado (DEC-025) e `pending` **nunca** é apagado nem pela purga. `ArtifactUploader::upload` faz `Resume` → `Upload` com os blocos do ticket → recibo; reconecta e retoma após corte, `OUT_OF_ORDER` e conteúdo divergente (até `max_attempts`); recusas `STORAGE_FULL`/`TEMPORARY` voltam ao chamador, que reagenda.

### Provas

SERVER: `cargo test -p tarantula-server --lib artifact_store` (15), `--test artifacts` (20; PostgreSQL descartável, `TARANTULA_TEST_REQUIRE_DB=1`), matriz de autorização e `roles` com as duas capacidades novas. AGENT: `--test artifacts` (7), `--test artifacts_e2e` (4; mTLS real com OpenSSL, banco `tarantula_test_*`; inclui corte de conexão por proxy TCP e verificação de que os blocos já confirmados não foram reenviados), `--test artifacts_proto_in_sync`. ENOSPC físico e modo Unix: `TARANTULA_TEST_SMALL_VOLUME` (tmpfs de 16 MiB no Podman). Revisão do Sênior: mais 8 mutações, todas mortas (organização suspensa emitindo ticket, falha do banco virando tentativa definitiva, operações de sessão de volta ao runtime, INTERACTIVE e ANONYMOUS fora da lista ampla, ACE de tipo desconhecido, subpasta existente sem conferência, ticket de outra organização saindo do AGENT). Não provado por teste: a recusa de um grupo amplo como **dono** da raiz (precisa de `SeTakeOwnership`; só a função pura `sid_is_broad` é testada) e a corrida do item B4. Mutações (uma proteção quebrada por vez, suíte rodada, alteração revertida; script fora do repositório): 32 proteções, 28 mortas (hash final e por bloco, ordem, duplicata divergente, trava por ticket, ACL de Users, `validate` antes do `finalize`, hash declarado, remoção da cópia duplicada, contagem de tentativas, capacidade da representação bruta, ticket de outro AGENT/organização/vencido, commit de ticket vencido, dedupe entre ativos na emissão e no commit, certificado de outro modo de PKI/revogado, vínculo inativo, teto, recibo com outro hash, purga de pendência, guarda de disco, ticket de outro conteúdo). **Sobreviveram quatro, todas camadas redundantes**: o AAD sem organização (a chave HKDF já inclui a organização: AGENT e SERVER), a conferência do SHA-256 inteiro na leitura do AGENT (o AEAD e o hash por bloco, mais o tamanho do arquivo, já a cobrem) e a conferência do hash do recibo em `ArtifactUploader::finish` (`ArtifactStore::confirm` repete a mesma conferência).

### Limites conhecidos

- Ticket só é emitido por código (`issue_ticket`); a entrega do segredo ao AGENT e a emissão por job pertencem a 03-T10/T13. Ticket vencido exige novo ticket (o AGENT mantém a cópia).
- Durabilidade de metadados do Windows (renome write-through, ACL) provada só em Windows 11; **Windows Server** (VM) segue sem prova, como a 02-T18 exige.
- A E/S do backend local é síncrona, executada em `spawn_blocking` (pool de bloqueio do tokio, 512 threads por padrão: muitos uploads simultâneos competem por ele). A validação final relê o arquivo inteiro (até 64 MiB por finalização). O teste `a_slow_validation_does_not_stall_the_runtime…` prova, com um runtime de uma thread, que uma validação de 400 ms não para um "heartbeat" de 10 ms.
- O ACL do diretório do AGENT é da instalação (OND-07); o AGENT não o verifica.
- A chave dos blocos no SERVER deriva da mesma `TARANTULA_ARTIFACT_KEY` dos eventos (separada por HKDF); a rotação de chave não existe ainda.
- Sem teste de carga: nada aqui declara vazão.
- **Épocas e auditoria de certificado (B5).** O canal de artefatos **não usa** o `session_epoch` e **não grava** `clone_suspected` / `agent.clone_suspected`: um certificado `superseded` simplesmente não autentica o upload (`authenticate_artifact_agent` é só leitura). A auditoria de uso de um certificado substituído continua sendo feita pelo canal de controle (`begin_agent_session`); gravá-la aqui exigiria uma rotina com escrita no caminho de autenticação (limitada a 1 por hora, como lá) e foi deixada de fora por não ser barata.
- **Leitura futura por HTTP (B7).** O handler HTTP que expuser `open_artifact` deve **auditar toda leitura de `raw` e `normalized`** (DEC-105; `OpenedArtifact.member == false` marca o administrador global sem vínculo) e uma listagem futura **não** pode expor o SHA-256 de `raw`/`normalized` a quem não é administrador (o hash de uma configuração de baixa entropia confirma um palpite). `open_artifact` responde `403` (sem a capacidade) versus `404` (inexistente ou de outra organização): oráculo de existência desprezível, aceito.
- **Varredura de órfãos (B1).** `sweep_orphans` não tem agendador (o 03-T14/operação deve chamá-la); use `older_than` **maior ou igual ao prazo máximo de ticket (7 dias) mais folga**, para nunca apagar o staging ou o arquivo final de um ticket ainda vivo.

## Transporte REST (03-T7)

Fontes: [DECISOES](../DECISOES.md) DEC-017, 036, 113, 126; [agent-rest.md](../desenvolvimento/agent-rest.md). Código: AGENT `src/collector/rest.rs` (`RestClient`, `RestCollector`, `TlsTrust`, `RestConfig`, `RestAuth`, `RestError`). O esquema do modelo não muda: o transporte `rest` (`allowed_path_prefixes`) e o passo `request{path, capture, max_bytes?, timeout_ms?}` (sempre GET) são os de 03-T3; `facts[].extract.by = json_pointer` lê a captura sanitizada.

### Decisões

- **Pilha e destino.** HTTP/1.1 mínimo sobre `tokio-rustls`/`rustls` com `ring` (TLS 1.2+), sem crate nova. Alvo = `SocketAddr` da configuração do AGENT; o cliente recebe um caminho, **nunca uma URL**, e o conteúdo coletado (corpo, `Location`) jamais vira alvo. **Nenhum redirecionamento é seguido**: 3xx é `rest_redirect_refused:<status>`.
- **Confiança fixada, obrigatória.** Âncora = CA (webpki: cadeia, nome, validade) e/ou SHA-256 do certificado do equipamento (a fixação por impressão digital não tem semântica temporal: o certificado exato é a âncora, sem conferir nome/validade; só a assinatura do handshake). **O modo CA depende de tempo confiável (DEC-036, falha fechada):** `RestConfig.time` (`TimeSource` do AGENT) é obrigatório com CA (`rest_invalid_config:time_source_required`), o rustls recebe um `TimeProvider` apoiado nele (`builder_with_details`) com o limite inferior comprovado do instante, e fora de `Trusted` o handshake falha com `rest_time_untrusted` antes do pedido; o relógio do sistema nunca é usado. Sem âncora não existe cliente; não há modo "sem verificação". Falha = `rest_pin_mismatch` ou `rest_untrusted_certificate:<unknown_issuer|name_mismatch|expired_or_not_yet_valid|bad_signature|invalid_certificate>` **antes** do primeiro byte do pedido (a credencial não é enviada). O valor da âncora por ativo é do inventário/credencial (03-T10); troca = alerta, nunca aceite silencioso.
- **Prefixos no limite de segmento**, forma do caminho idêntica à do validador do modelo (`/`, sem `..`, `//`, `%`, `\`, `#`; consulta `[A-Za-z0-9=&_.,-]`), conferidos de novo pelo AGENT. O validador do SERVER usa `starts_with` (mais frouxo: `/a/b` casa `/a/bc`); o AGENT é mais estrito. Alinhar o validador do SERVER ao limite de segmento é melhoria sugerida (fora desta trilha).
- **Tetos:** cabeçalho 16 KiB/64 campos (e linhas de chunk-size/trailer com teto próprio, também sem `\r\n`; leitura sem cópia por chunk); corpo `min(max_bytes do passo, o que resta de limits.max_bytes do fluxo)`; linhas `limits.max_lines`; JSON profundidade ≤ 32 e ≤ 100 000 chaves (configuração do AGENT, varredura sem alocar; JSON declarado precisa ser válido); prazos de conexão (10 s), leitura ociosa (10 s) e total do pedido (`timeout_ms`/`step_timeout_ms`, limitado ao resto de `max_duration_ms`; teto 300 s). Sem descompressão (`Accept-Encoding: identity`; `Content-Encoding` diferente de identidade é recusado).
- **Resposta estrita:** `Content-Length` único e numérico (≤ 12 dígitos) ou `chunked` (nunca os dois), `Content-Type`/`Content-Encoding` não duplicados, CRLF, ASCII, sem controle (inclusive na linha de status), 1xx recusado, fim de conexão só com `close_notify`; não-2xx é `rest_http_status:<n>` sem ler o corpo.
- **Credenciais** de `Credentials`: Basic (`username`+`password`), Bearer (`password` = token) ou cabeçalho nomeado (`password` = valor); `Zeroizing`; nada em log/erro/`Debug`/`StepRecord`; os valores (e o Basic codificado) são trocados por `********` nas três representações. O esquema do modelo não tem campo de cabeçalho: cabeçalhos extras vêm da configuração do AGENT, validados (nome `token`, sem enquadramento/hop-by-hop, sem nome de credencial como `Authorization`/`X-Api-Key`, sem duplicata, no máximo 8) e seus valores são tratados como segredo; credencial/extra curto demais (< 6) gera `note = short_secret_not_scrubbed` no passo (igual ao motor).
- **Fluxo.** `RestCollector::run_flow` devolve o `CollectionOutcome` do motor (bruta/normalizada/sanitizada, hashes, fatos, `steps_log`; falha = `CollectFailure` com o parcial). O `Collector` de sessão segue devolvendo `UnsupportedTransport` para `request`: o despachante (03-T10/T13) escolhe por `flow.transport`.

### Códigos de erro (estáveis; `RestError::code()` e `CollectError::Transport(Io(codigo))`)

`rest_invalid_config`, `rest_missing_credential`, `rest_invalid_credential`, `rest_path_rejected`, `rest_connect_failed`, `rest_connect_timeout`, `rest_pin_mismatch`, `rest_untrusted_certificate`, `rest_tls_failed`, `rest_timeout`, `rest_write_failed`, `rest_read_failed`, `rest_bad_response`, `rest_redirect_refused`, `rest_http_status`, `rest_response_too_large`, `rest_json_rejected`. O `Display` acrescenta só o número do status ou um motivo estático (`rest_path_rejected:outside_allowed_prefixes`).

### Provas

`cargo test -p tarantula-agent --offline --lib collector::rest` (9: base64, caminho, cabeçalho de resposta, JSON, chunked, tetos de linha, corte no `Content-Length`, chunks de 1 byte) e `--test collector_rest_tls` (13, com tempo confiável/não confiável/deslocado em CA e impressão digital), `--test collector_rest_http` (10), `--test collector_rest_flow` (8): servidor HTTPS de teste em loopback com PKI descartável (`openssl`, certificados de 2 dias): CA certa/errada/nome errado; autoassinado por impressão digital (certa, errada, impostor no mesmo endereço, certificado público repetido sem a chave, TLS 1.3 e 1.2); CA mais impressão digital; servidor só TLS 1.2, sem TLS, porta fechada, handshake parado; redirecionamentos 301/302/303/307/308 sem tocar o alvo; status; resposta enorme nos três enquadramentos; JSON profundo, com muitas chaves e inválido; caminhos fora do prefixo e malformados sem abrir conexão; silêncio e gotejamento (prazo de leitura e total); respostas malformadas, truncadas ou ambíguas; segredo ausente de erro, `Debug` e log mesmo quando o servidor ecoa a credencial; URL no conteúdo coletado nunca usada; tetos do modelo e do fluxo. `--test collector_rest_lab` contra a persona REST/FortiOS do laboratório (`TARANTULA_LAB_SIM_RUNTIME`, `TARANTULA_TEST_REQUIRE_LAB=1`; sem o laboratório pulam). Mutações provadas (proteção quebrada, ao menos um teste falha, código restaurado; 23 mortas): impressão digital não conferida; cadeia da CA não verificada; CA mais impressão digital só com a CA; assinatura do handshake TLS 1.3 e TLS 1.2 não verificada; prefixo sem limite de segmento, prefixo não exigido, prefixo do cliente não validado, consulta sem alfabeto restrito, caminho não conferido no cliente; teto de resposta por `Content-Length`, por `chunked` e até o fim da conexão; 3xx tratado como sucesso; profundidade e chaves de JSON sem teto, JSON só varrido se declarado; prazo total removido; Basic codificado não apagado; `Content-Encoding` aceito; `Content-Length` junto de `chunked` aceito; cabeçalhos de enquadramento aceitos; fim de conexão sem `close_notify` aceito. Revisão do Sênior (13 mutações, todas mortas): relógio do rustls = relógio do sistema; CA sem exigir fonte de tempo; fonte de tempo ignorada no modo CA; sem teto de linha de chunk-size/trailer sem `\r\n`; sem teto do cabeçalho sem `\r\n\r\n`; sem teto de 12 dígitos do `Content-Length`; corpo não cortado no `Content-Length`; linha de status sem filtro de controle; `Content-Type` e `Content-Encoding` duplicados aceitos; valores de cabeçalho extra fora da troca de segredos; aviso `short_secret_not_scrubbed` ausente; nome de credencial aceito como extra. Duas sobreviventes viraram remoção de código redundante (desligar a retomada de sessão: o rustls já não retoma sem tempo; teto de linha achada além do limite: já coberto pelo tamanho do chunk e pelo total de trailers). A primeira rodada deixou sobreviver o teto "até o fim da conexão" (o teste só via o resultado depois de ler tudo); o teste passou a usar um fluxo de 6 GB e a mutação morre. Buffers de segredo (pedido, `Authorization`) são montados por `concat`, de uma só alocação, sem realocar uma cópia sem zerar: não detectável por teste, garantido por construção.

### Limites conhecidos

- Só GET e só leitura; sem login por cookie (AOS-CX exige `POST /rest/v10.08/login`) nem escrita REST (OND-04). Sem reuso de conexão, HTTP/2, proxy, compressão.
- A persona REST do laboratório é sintética (rotas e JSON de teste); **nenhum equipamento real** foi consultado e a maturidade `validated_device` continua sem evidência.
- O modo só-impressão-digital não confere validade nem nome do certificado do equipamento (sem semântica temporal; o certificado exato é a âncora); a rotação do certificado do equipamento e o armazenamento da âncora por ativo (03-T10) são requisito aberto. No modo CA o instante é o limite inferior comprovado do `TimeSource` (incerteza de NTS ignorada) e quem integra (03-T10) precisa entregar `RestConfig.time`.
- Só Windows 11 foi executado; Linux e Windows Server não.
- `scrub_all`/`scrub_text` e a regra de segredo curto estão duplicados de `engine.rs` (dívida de integração).
- Dívida da revisão do Sênior: TLS 1.2 sem exigir EMS (avaliar `require_ems` após testar compatibilidade com equipamentos) e validador de prefixo do SERVER (`crates/device-model/src/validate.rs`, `starts_with`) mais frouxo que o AGENT (limite de segmento): alinhar. Compatibilidade de status/chunk (extensão de chunk, 304, status fora de faixa) e processo (TDD, laboratório vazio sem `REQUIRE_LAB`) descartados.
- Cópia por chunk (M4) corrigida por construção; o teste de chunks de 1 byte só pega regressão grosseira (a cópia custava ~0,3 s em 6 MiB).

## Ingestão, versões e fatos (03-T12)

Fontes: [DECISOES](../DECISOES.md) DEC-023, 025, 027, 036, 044, 067, 070/071, 082, 105, 126 (#4), 127 (P-14); REQ-018; [roadmap](../superpowers/plans/2026-10-22-roadmap-produto-completo.md) 3.3 (Armazenamento, 03-T12); [ARQUITETURA](ARQUITETURA.md) (`config_collections`, `config_versions`, `asset_configuration_state`). Código: [`src/config_ingest.rs`](../../Tarantula-SERVER/src/config_ingest.rs) (relatório, regras, consumidor), [`src/config_versions.rs`](../../Tarantula-SERVER/src/config_versions.rs) (leitura HTTP), migrações [`0150_config_ingest.sql`](../../Tarantula-SERVER/migrations/0150_config_ingest.sql) e [`0151_config_ingest_review.sql`](../../Tarantula-SERVER/migrations/0151_config_ingest_review.sql) (correções da revisão do Sênior sobre a 0150, que é imutável), contrato HTTP em [`admin.openapi.yaml`](../../Tarantula-SERVER/protocol/admin.openapi.yaml), provas em `tests/config_ingest.rs`.

**Estado.** Implementado e provado contra o PostgreSQL descartável e o armazenamento local real (artefatos enviados pelo canal da 03-T11). **Não** há quem emita relatórios: o AGENT ainda não produz o evento (o executor de jobs é a 03-T13) e `agents.rs`/o fechamento de job ainda não chamam `ingest`; esta tarefa entrega o contrato do evento, a função de ingestão e o consumidor.

### Dados (migração 0150)

| Tabela | Conteúdo | Escrita |
|---|---|---|
| `config_collections` | uma linha por **relatório** recebido: `changed`, `unchanged` ou `failed`; instante observado, chegada central (`received_at`), duração, `version_id` (a versão criada ou confirmada), `error_code`, `late`, `observed_clamped`, AGENT (obrigatório), `report_id` + `report_sha256`; a identidade do relatório é `(organização, AGENT, report_id)` (0151) | só `ingest_config_collection`; `UPDATE` recusado por gatilho |
| `config_versions` | uma linha por conteúdo normalizado distinto, **imutável** (`UPDATE`/`DELETE` recusados, também ao dono): três representações (`raw`/`normalized`/`sanitized`: id do artefato e SHA-256), modelo publicado (FK por hash), `sequence_number` (carimbo de chegada), `previous_version_id`, `logical_bytes` | idem |
| `asset_configuration_state` | projeção por ativo: versão atual, `last_collected_at` (frescor), última tentativa e seu resultado, `next_sequence`, `versions_count`; **nunca regride** (gatilho: versão atual, frescor, última tentativa e contadores só avançam) | idem |
| `asset_facts` | último valor observado de cada fato (`name`, `value` jsonb, `observed_at`); no máximo 256 nomes por ativo | idem |

RLS `FORCE` nas quatro (política do dono para a rotina; leitura do runtime só dentro do contexto da própria organização). O runtime tem **apenas `SELECT`**. Estimativa para a retenção (03-T16), sem implementá-la: `config_versions.logical_bytes` (soma dos tamanhos das três representações; **não** é uso de disco, os artefatos são deduplicados) e os índices `(organization_id, created_at)` / `(organization_id, received_at)`. A idade conta de `created_at`/`received_at` (confirmação central, DEC-027); o instante observado continua guardado. As FKs de `config_versions` para `config_artifacts` são `RESTRICT`: um artefato referenciado sobrevive (a 03-T16 precisará retirar a versão antes).

### Relatório e evento (`TARANTULA_AGENT_COLLECTION_V1`)

`CollectionReport` (organização, ativo, `report_id`, AGENT **obrigatório**, job opcional, instante observado em segundos, duração) com um de dois resultados: **sucesso** (`model_sha256`, SHA-256 dos artefatos `raw`, `normalized` e `sanitized` **já comitados**, e os fatos) ou **falha** (`error_code` em `[a-z][a-z0-9_]{0,47}`, nunca texto do equipamento). O payload do evento é `TARANTULA_AGENT_COLLECTION_V1\n` + JSON (`deny_unknown_fields`, hashes em hexadecimal minúsculo) e **não leva a organização**: ela vem do recibo ou do subject do broker. **A identidade do AGENT também vem do recibo / da sessão autenticada, nunca do payload**: `CollectionReport::from_payload(organização, agente_do_recibo, payload)` aceita o campo `agent_id` do payload apenas se for igual ao do recibo e recusa a divergência (`Invalid("agent_id")`); o consumidor do broker (`CollectionConsumer`) acha o AGENT no recibo durável do evento (`collection_event_agent`, 0151) cujo id é o `report_id` (32 hexadecimais) e recusa (`agent_not_bound`) o relatório sem recibo; relatórios com `report_id` `<job>:<tentativa>` viajam pela sessão do AGENT, que conhece a própria identidade. `report_id` é a identidade do relatório **dentro do AGENT** (id do evento do AGENT em hexadecimal, ou `<job>:<tentativa>`): um AGENT não ocupa nem lê o id de outro; `report_sha256` é o resumo do conteúdo inteiro. Fatos: até 64 por relatório, nome `[a-z][a-z0-9_.]{0,63}`, valor = texto ≤ 256 caracteres sem controle nem caractere invisível, inteiro, booleano, ou lista/mapa limitados (≤ 512 itens, ≤ 32 chaves, profundidade 3; nada de `null` nem ponto flutuante), ≤ 16 KiB cada e ≤ 40 KiB no total (um evento cabe em 64 KiB, DEC-082; fatos maiores irão pelo canal de artefatos: **dívida**). O prefixo `TARANTULA_AGENT_FACTS_V1` do roadmap não é usado: os fatos viajam no relatório.

### Regras (uma rotina SQL, `ingest_config_collection`, chamada por `config_ingest::ingest`)

- **Mesma coleta, nenhuma versão.** Compara-se o SHA-256 **normalizado** com o da versão em vigor no instante observado. Igual: `unchanged`, só uma coleta e o frescor (`last_collected_at`); os artefatos nem são consultados. Diferente: uma versão nova com os três artefatos (`ativo`+`representação`+`sha256`, comitados; senão `PTA23`, **tentar de novo**) e o modelo (FK; desconhecido = `PTA24`). Voltar a um conteúdo antigo (A, B, A) é **versão nova**.
- **Chegada tardia não regride.** O histórico se ordena por instante observado e depois por chegada. Um relatório observado **antes** da tentativa mais recente já registrada (`late`) é guardado onde aconteceu (sua `previous_version_id` é a versão em vigor naquele instante; mais velho que todas, compara-se com a mais antiga), mas **não** vira a versão atual, não move o frescor, não troca o resultado da última tentativa, não substitui um fato mais novo e não altera o estado observado do ativo. A versão atual muda **só se o relatório for observado no instante da última coleta de sucesso ou depois dele** (`observed >= last_collected_at`; a chegada desempata): com A@100, A@500 (`unchanged`) e depois B@300, B vira versão mas **A continua em vigor**. Antes da 0151 a regra comparava `(observado, chegada)` com a versão atual, e B@300 virava a atual mesmo havendo uma coleta de sucesso mais nova. **A cadeia `previous_version_id` pode não ser linear** com chegada tardia (B@300 aponta para A@100 e a coleta A@500 já confirmara A): a ordem da história é por instante observado; a cadeia só diz qual era a versão em vigor no instante de cada uma.
- **Relatório repetido, um efeito.** O mesmo `report_id` **do mesmo AGENT** com o mesmo conteúdo devolve o primeiro resultado (`replayed`) sem tocar nada (nem auditoria nem evento); com outro conteúdo ou outro ativo é `PTA25` (`ReportConflict`, nada gravado). Dois ativos que relatam o mesmo id ao mesmo tempo não dividem a trava de ativo: a chave única `(organização, AGENT, report_id)` decide e o perdedor recebe `23505`, que `config_ingest` mapeia para o mesmo `ReportConflict` (não é erro de banco reentregável). O consumidor ainda passa pelo inbox (`outbox::apply`, consumidor `config_ingest`), então a reentrega da mesma mensagem é `Duplicate` e o mesmo relatório publicado sob outro id de mensagem continua um efeito só.
- **Falha é degradação visível, nunca sucesso.** Uma falha grava a coleta `failed`, não cria versão nem move o frescor, atualiza a última tentativa e o `observed_status` do ativo (`auth_failed` para `auth_failed`, `authentication_failed`, `missing_credential`, `invalid_credential` e `credential_*`; `collection_failed` para o resto), com auditoria e evento. Um sucesso mais novo devolve `reachable` (a evidência mais recente vale nos dois sentidos; um ativo excluído logicamente mantém o estado). A base de tempo de `observed_status_at` aqui é o instante observado, a dos eventos de status é a confirmação central (`apply_agent_asset_status`): comparação aproximada entre as duas, **dívida** aceita.
- **Relógio (DEC-036).** Um instante observado no futuro é impossível: a ordenação usa o instante da chegada e a linha leva `observed_clamped`. Não existe limite inferior (um relógio zerado só põe o relatório no começo da história).
- **Resultado aceito nunca é descartado** (DEC-025, DEC-070/071): a ingestão **não olha o estado da organização** (suspensa ou não). Exige: contexto da transação = organização do relatório (`PTA20`); AGENT **sempre nomeado**, com identidade e vínculo ativos (`PTA01`; sem AGENT a checagem de vínculo poderia ser pulada: o banco recusa `NULL` com `22023`); o `job_id`, se houver, de um job da organização (`PTA26`, `JobNotFound`, não reentregável); o ativo existente na organização (`PTA03`) e **não excluído logicamente** (`PTA27`, `AssetDeleted`, não reentregável: ativo excluído não recebe resultado novo, e o upload de conteúdo para ele também já não é possível). Um relatório repetido de ativo hoje excluído recebe `AssetDeleted`, não o primeiro resultado. `duration_ms` acima de `i32::MAX` é `Invalid("duration_ms")`, nunca gravado como `NULL`.
- **Concorrência.** A linha de `asset_configuration_state` é a trava do ativo (`FOR UPDATE`): duas ingestões do mesmo conteúdo ao mesmo tempo terminam com **uma** versão (provado com 8 simultâneas por 6 rodadas).

### Transação, auditoria e outbox

Numa transação: coleta, versão, fatos, projeção, estado observado, **auditoria** e **outbox**. Auditoria sem ator **gravada dentro da própria rotina** (SECURITY DEFINER; desde a 0151 a política só admite o dono do esquema para estas duas ações e o runtime não tem mais como inserir estas linhas; a leitura da auditoria por RLS não muda): `config.version_created` (`asset_id`, `version_id`, `collection_id`, `sequence`, `late`) e `config.collection_failed` (`asset_id`, `collection_id`, `error_code`, `late`); as chaves novas entraram em `DETAIL_KEYS` de `audit_read.rs`. Eventos (`outbox::enqueue`, chave de deduplicação `config_version:<id>` / `config_collection:<id>`): `config.version_created` (com `current`) e `config.collection_failed`, só com **identificadores** (nunca o hash `raw`/`normalized`, B7). Uma coleta que não achou nada novo não é auditada nem anunciada: ela própria é a linha de `config_collections`.

### API de leitura (sob `/organizations/{o}/assets/{a}/`; `401` antes de tudo, depois organização `404`, capacidade `403`, só então a consulta)

| Rota | Capacidade | Resposta |
|---|---|---|
| `GET versions[?cursor&limit]` | `ArtifactRead` (todo membro) | página (`data`, `next_cursor`: id da última versão) do mais novo ao mais antigo **por instante observado**; `ETag` fraco que muda a cada ingestão do ativo e com o cursor, o limite e a variante do leitor (`a` administrador / `m` membro) |
| `GET versions/{v}` | `ArtifactRead` | a versão; `ETag` forte: o id, com sufixo `-a` no corpo do administrador e `-c` enquanto a versão é a atual (`current` muda no corpo quando outra assume) |
| `GET versions/{v}/content?representation=` | `sanitized`: `ArtifactRead`; `normalized`/`raw`: `ArtifactReadRaw` (**administradores**, P-14) | `{version_id, representation, sha256, size_bytes, text}` (UTF-8, ≤ 4 MiB: `413 content_too_large`; `422 content_not_text`; conteúdo verificado contra o SHA-256, `503 artifact_corrupt`; sem armazenamento configurado, `503 artifact_storage_unavailable`) |
| `GET configuration` | `ArtifactRead` | versão atual, `versions_count`, `last_collected_at_unix_seconds`, `last_attempt`, `last_collection`; `ETag` que muda a cada ingestão |
| `GET facts` | `AssetRead` | até 256 fatos por nome com o instante observado |

Nenhuma capacidade nova (`Capability::ALL` continua 30; matriz T-04: três linhas novas em `tests/authorization_matrix.rs`, a versão por id e o conteúdo ficam em `tests/config_ingest.rs`, que precisa de conteúdo real). O membro lê **só a sanitizada**; o `raw_sha256` e o `normalized_sha256` só aparecem para quem tem `ArtifactReadRaw` (o hash de uma configuração de baixa entropia confirma um palpite) e o id do artefato nunca aparece. **Toda** leitura de `raw` ou `normalized` é auditada **antes** de o conteúdo sair (`config.content_read`: ativo, versão e representação, nunca o texto); a sanitizada e as demais leituras só geram evento para o administrador global sem vínculo (DEC-105: `config.content_read`, `config.versions_listed`, `config.version_read`, `config.configuration_read`, `config.facts_listed`). Ativo ou versão de outra organização (ou de outro ativo) é `404`, igual ao inexistente; o cursor de outro ativo é `400 invalid_format`; ativo excluído logicamente é `404`.

### Segredo no derivado

A ingestão **não toca conteúdo**: só hashes, contadores, códigos e fatos curtos extraídos do texto **sanitizado** pelo AGENT. O que é derivado (as quatro tabelas, auditoria, outbox, respostas a membros) não contém o segredo que `raw` e `normalized` carregam, e o teste `nothing_derived_carries_the_secret…` o prova varrendo as linhas, a trilha, o outbox e toda resposta de leitor e operador. **Limite:** o SERVER confia que o AGENT sanitizou (ele já detém as credenciais); não re-sanitiza nem confere o conteúdo da sanitizada contra o modelo. Endurecimento possível: reaplicar as redações do modelo no SERVER antes de aceitar a versão.

### Dependências

Nenhuma nova: só crates já dependências do SERVER (`tarantula-device-model` para `hex`, `decode_sha256` e `sha256`; `serde`, `serde_json`, `sqlx`, `axum`). O `Cargo.lock` não muda.

### Provas

Com o PostgreSQL descartável (`TARANTULA_TEST_REQUIRE_DB=1`, dono NOSUPERUSER NOBYPASSRLS, `TARANTULA_TEST_MIGRATION_DATABASE_URL`, `TARANTULA_TEST_DATABASE_URL`): `cargo test -p tarantula-server --test config_ingest` (15 testes: primeira coleta com auditoria e outbox; mesma coleta sem versão; cadeia A, B, A; chegada tardia (versão, sucesso e falha) em ordem, sem regressão; replay, conflito e consumidor/inbox; falha, falha de credencial, sucesso que levanta, falha velha, ativo excluído; relatório não confiável (AGENT de outra organização, modelo, artefato pendente ou de outro ativo, identificadores) sem nada gravado; isolamento entre organizações (contexto, RLS, 404 em todas as rotas); oito ingestões simultâneas do mesmo conteúdo por seis rodadas; leitor/operador/administrador/global em cada representação e auditoria da leitura bruta; nenhum segredo nem hash `raw`/`normalized` no derivado; estado, última coleta e fatos; paginação por cursor; instante futuro; proteções do próprio banco) e, sem banco, `--lib config_ingest` (4). Também: `--test authorization_matrix` (+3 endpoints), `--test contract`, `--test migrations_checksums`, `--test audit_read`, `--test roles`, `--test authorization` e o lint `tools/openapi_lint.py` (0 violações). **Mutações** (uma proteção quebrada por vez, a suíte rodada, a alteração revertida; 27 no SQL e 15 no Rust): todas mortas, exceto duas camadas redundantes que sobrevivem sozinhas — o filtro de organização do artefato na rotina (o id do ativo já é único e a FK composta o cobre) e a checagem prévia de `ArtifactReadRaw` no conteúdo (o `open_artifact` repete; desligadas as duas, o teste falha). Cobrem a detecção de coleta idêntica, a versão atual e a detecção de chegada tardia, o replay e o conflito, a degradação por falha e a distinção de credencial, a guarda do estado observado e do ativo excluído, o fato mais antigo, o instante futuro, o contexto e o vínculo do AGENT, o escopo do artefato por ativo, o modelo desconhecido, o teto de fatos, a trava por ativo, os gatilhos de imutabilidade e de não regressão, a política de leitura, os privilégios do runtime e o `FORCE`, o hash `raw` mostrado a todos, a auditoria da leitura bruta, o filtro de ativo na versão, no conteúdo e no cursor, a verificação do ativo em cada rota e o hash normalizado no payload do evento.

### Revisão do Sênior (migração 0151): provas

`tests/config_ingest.rs` passou a 22 testes (+7: chegada tardia com outro conteúdo sobre sucesso mais novo, A@100/A@500/B@300 e o empate em `+500`; `report_id` por AGENT e corrida entre ativos pela chave única; AGENT obrigatório no banco e `job_id`; ativo excluído; auditoria dentro da rotina e runtime sem como forjá-la; ETags; índices de FK) e `--lib config_ingest` (+2: identidade do recibo contra o payload, `duration_ms`). `tests/assets_lifecycle.rs`: a purga pula o ativo com histórico (estado e fatos, duas organizações) e purga os demais sem erro. **Mutações** (SQL aplicado direto ao banco descartável e revertido; Rust no arquivo e revertido), todas mortas: critério antigo da versão atual, `>` no lugar de `>=`, replay sem filtrar o AGENT, AGENT opcional, sem checagem do job, sem checagem de ativo excluído, sem auditoria de `changed`, purga sem a guarda de estado e sem a guarda de fatos, política de auditoria aberta ao runtime, 23505 sem mapear, divergência do AGENT do payload, `duration_ms` sem validar, ETag sem `-c`, sem cursor e sem variante, consumidor que aceita relatório sem recibo.

### Limites conhecidos e dívidas

- **Requisitos abertos para a 03-T13 (revisão do Sênior).** (1) O vínculo AGENT↔ativo por atribuição do pacote (Z1/02-T13) ainda não é conferido na ingestão: hoje basta o AGENT ter vínculo ativo com a **organização**; quando o pacote atribuir ativos a AGENTs, a rotina deve exigir a atribuição. (2) O job só é conferido como job **da organização**: a tabela `jobs` não registra o ativo nem o AGENT do lease (`lease_holder` é texto livre); a 03-T13 deve gravar ativo e AGENT no job e a rotina deve comparar (job do ativo, lease do AGENT, token de fencing). (3) **Relógio do AGENT atrasado**: um `observed_at` muito no passado põe o relatório no começo da história e, pela regra `>= last_collected_at`, não vira a atual; falta um indicador `observed_skewed` (instante observado muito anterior ao do recibo) para a operação sinalizar o AGENT com o relógio errado. Não implementado aqui.
- **Ninguém emite o relatório.** O AGENT não produz `TARANTULA_AGENT_COLLECTION_V1` e `agents.rs` não o decodifica; a 03-T13 (fechamento de job) ou o caminho de eventos do AGENT deve chamar `ingest` na mesma transação do recibo (`commit_agent_event`), como `apply_agent_asset_status` faz, ou publicar o evento para o consumidor `CollectionConsumer` (que **não** está registrado em `serve`). Um relatório cujo artefato ainda não foi comitado devolve `ArtifactsPending`: o consumidor falha com esse código e o broker reentrega, mas a quinta entrega o vira **poison** (`messaging.message_failed`): quem emitir deve enviar o relatório **depois** do commit do upload.
- **Purga de ativo (0151).** `purge_deleted_assets` (0047) falhava por FK (`23503`) quando o ativo tinha versões ou artefatos, e o lote inteiro (a instalação) deixava de purgar. A 0151 a substitui (`CREATE OR REPLACE`) para **pular** o ativo que ainda tem histórico de configuração (`asset_configuration_state`, `config_versions`, `config_collections`, `asset_facts`, `config_artifacts` ou `artifact_upload_tickets`, por organização + ativo) e purgar os demais. O ativo com histórico permanece (excluído logicamente) até a retenção (03-T16, DEC-027) remover o histórico; só então a purga o alcança. Índices de apoio: `config_artifacts(organization_id, asset_id)` e `artifact_upload_tickets(organization_id, asset_id)`.
- **Sem retenção.** `config_versions`/`config_collections` só crescem; nenhuma exclusão (gatilho). A 03-T16 troca os gatilhos em migração própria.
- **Sem diff por versão.** `POST /diff` segue recebendo os dois textos; a comparação por referência a versões (e entre equipamentos) reusa `diff::compare` e ainda não existe. A leitura de conteúdo devolve JSON (≤ 4 MiB), não `text/plain`, nem cabeçalho condicional (`If-None-Match` não é tratado).
- O `ETag` de `configuration` e o fraco de `versions` mudam a cada ingestão do ativo (inclusive de coleta sem mudança), não só quando o corpo muda.
- Fatos novos além de 256 nomes por ativo são descartados em silêncio (a coleta é mantida). Os valores observados (modelo, firmware) **não** são copiados para os campos do inventário.
- `observed_status` de falha/sucesso e eventos de status do AGENT compartilham o mesmo par de colunas com bases de tempo diferentes (ver acima).
- A leitura de conteúdo é síncrona (`spawn_blocking`) e relê o arquivo inteiro até 4 MiB por chamada; sem limite de simultaneidade (o do diff é 4).
- A ingestão aceita relatório para organização suspensa (resultado preservado, DEC-070/071); para ativo excluído logicamente ela recusa (`AssetDeleted`), e a leitura também.

## Pacote de operação (02-T13)

Fontes: [DECISOES](../DECISOES.md) DEC-014, 020, 021, 026, 030, 035, 036, 041, 124, 126; [ARQUITETURA](ARQUITETURA.md) "Agenda, credenciais e tempo — DEC-041". Código: SERVER [`src/operation_package.rs`](../../Tarantula-SERVER/src/operation_package.rs), migrações [`0140_operation_packages.sql`](../../Tarantula-SERVER/migrations/0140_operation_packages.sql) e [`0141_operation_package_review.sql`](../../Tarantula-SERVER/migrations/0141_operation_package_review.sql) (revisão do Sênior), bytes assinados e tetos em [`crates/contracts/src/operation_package.rs`](../../Tarantula-SERVER/crates/contracts/src/operation_package.rs), protocolo 1.3 em [`protocol/agent_session.proto`](../../Tarantula-SERVER/protocol/agent_session.proto); AGENT [`src/package.rs`](../../Tarantula-AGENT/src/package.rs), migrações `0010_operation_package.sql` e `0011_status_schedule_package_revision.sql`, `src/spool.rs` (agendas), `src/collector/host_keys.rs` (selo v2), `src/session.rs`, `src/supervisor.rs`, `src/status_scheduler.rs`, `src/config.rs` (`server.package_signing_key` e `server.package_signing_keys`). Provas: `Tarantula-SERVER/tests/operation_package.rs`, `Tarantula-AGENT/tests/package.rs`, `tests/package_e2e.rs` (SERVER real, PostgreSQL, mTLS) e os testes de `session::` no AGENT.

### Canal e versão (1.3, aditivo)

O pacote viaja pelo stream de sessão que já existe: **não há multiplexação nova do `request_credential`** (o bloqueio de ativação da 03-T10 continua separado). Cada pacote vai em um **`ServerFrame` próprio**, logo depois de `SessionAccepted` (revisão A2 do Sênior: antes todos os pacotes das organizações do hello somavam-se no mesmo quadro e o teto de mensagem do cliente limitava a **soma**):

- `SessionAccepted.package_frames` anuncia quantos quadros seguem (no máximo um por organização do hello); o AGENT lê exatamente esse número, antes de enviar qualquer coisa, e cada um é `ServerFrame.operation_package` ou `ServerFrame.package_withheld`.
- `PackageWithheld{organization_id, reason_code}` = o SERVER não pôde emitir o pacote daquela organização (`too_large`: acima dos tetos; `unavailable`: falha ao montá-lo). O AGENT segue com o pacote que tem, registra o motivo (`SyncReport.package = Withheld`, log `package_withheld` quando o motivo muda) e não responde.
- `AgentHello.packages_held` (a revisão que o AGENT já tem por organização) e `AgentFrame.package_ack` (AGENT→SERVER, sem resposta) como antes. O campo 6 de `SessionAccepted` (`operation_packages`) foi **reservado**: o 1.3 ainda não tinha saído, então a semântica mudou antes do primeiro lançamento em vez de abrir um 1.4; a negociação 1.2/1.3 é a mesma.
- `PROTOCOL_MINOR = 3` nos dois lados. O cliente tonic do AGENT configura `max_decoding_message_size(MAX_SERVER_MESSAGE_BYTES)` (5 MiB) e o servidor `max_encoding_message_size` igual (`tarantula-contracts`): o padrão do tonic (4 MiB) é menor que o teto do corpo (4 MiB) mais o envelope.

| Situação | Comportamento |
|---|---|
| SERVER com `TARANTULA_PACKAGE_SIGNING_KEY` e AGENT com `server.package_signing_key(s)` | sessão 1.3: as agendas de status vão **dentro** do pacote assinado e `status_schedules` fica vazio; o AGENT recusa a sessão se vier lista não vazia ou quadros de pacote que não pediu / além de um por organização (`InvalidAcceptance`) |
| SERVER sem a chave | negocia no máximo 1.2 (não há sessão 1.3 sem pacote) |
| AGENT sem chave configurada | anuncia 1.2, nunca recebe pacote, segue com as agendas sem selo (regime anterior) |
| AGENT **com** chave configurada recebe uma sessão 1.2 (SERVER sem a chave, ou rebaixado, ou intruso) | a lista sem selo é **ignorada, mesmo antes de qualquer pacote** (revisão B2): com a chave configurada o AGENT só aceita agenda dentro de pacote assinado. Consequência operacional: configurar a chave no AGENT antes de o SERVER assinar deixa a organização **sem agendas** até a primeira sessão 1.3; ligue a chave no SERVER primeiro |
| AGENT que já instalou um pacote recebe a lista sem selo | a lista é **ignorada** (sem retorno ao regime sem selo) |

### Assinatura

`OperationPackage{body, signature, key_id}`: `body` é a `OperationPackageBody` serializada e a assinatura Ed25519 (64 bytes, a chave dedicada `TARANTULA_PACKAGE_SIGNING_KEY` da 03-T10) cobre `"tarantula/operation-package/signature/v1\0"` + `u32` BE do comprimento + os **bytes exatos** do corpo (domínio separado da assinatura de credenciais). O AGENT verifica antes de decodificar qualquer campo: não há reserialização canônica a manter igual nos dois lados e nenhum campo é confiado sem o selo.

**Rotação da chave de assinatura (revisão M3).** `key_id` = os 16 primeiros bytes do SHA-256 da chave **pública**; ele só **escolhe** qual das chaves configuradas verifica (uma ou duas: `server.package_signing_key` e/ou `server.package_signing_keys = [..]`, no máximo duas e diferentes). Quem valida é a assinatura: `key_id` ausente/curto = `malformed`; `key_id` que nenhuma chave configurada tem = `unknown_key`; `key_id` de uma chave configurada que **não** assinou = `bad_signature`. O SERVER assina com a chave atual, informa o `key_id` e o inclui no hash do conteúdo, então trocar a chave **gera uma revisão nova** na próxima sessão (não espera a reemissão diária). Procedimento em 3 passos, sem janela sem pacote:

1. **AGENTs:** configure a chave NOVA junto da atual (`package_signing_keys = ["<nova>"]` ao lado de `package_signing_key = "<atual>"`) e reinicie; todos passam a aceitar as duas.
2. **SERVER:** troque `TARANTULA_PACKAGE_SIGNING_KEY` pela nova e reinicie. Cada AGENT recebe, na sessão seguinte, uma revisão nova assinada pela chave nova (confira `operation_package.acked` por AGENT/organização).
3. **AGENTs:** quando todos tiverem confirmado um pacote da chave nova, retire a chave antiga da configuração. Um AGENT que ficar só com a antiga recusa os pacotes novos (`unknown_key`) e segue com o pacote que tem até ele vencer.

**Runbook (B9).** Remover a chave de assinatura da configuração do AGENT **depois** de ter instalado um pacote deixa a organização **sem agendas** até o pacote instalado vencer (o AGENT volta a anunciar 1.2, a lista sem selo é ignorada porque um pacote já foi instalado, e ao vencer o pacote o portão suspende tudo da organização). Para voltar ao regime sem selo é preciso reinstalar o AGENT/store da organização; não existe volta pelo arquivo de configuração.

### Conteúdo (por AGENT e organização, mesmo em AGENT compartilhado)

| Campo | Fonte no SERVER |
|---|---|
| `agent_instance_id`, `organization_id` | destino: o AGENT confere os dois |
| `package_revision` | por (AGENT, organização), só cresce; é o **piso** do AGENT |
| `binding_revision` | revisão do vínculo AGENT↔organização (a "época de atribuição") |
| `issued_at`, `valid_until` | relógio do banco; 45 dias fixos (provisório, DEC-035 deixa os valores abertos; o AGENT aceita de 1 hora a 400 dias, e 1 hora é o menor que as rotinas SQL emitem) |
| `expiration_policy` | `organization_package_policy` (DEC-026): `affected_operations` (padrão, também sem linha) ou `organization` |
| `telnet_organization_enabled`, `assets[].telnet_asset_enabled` | `organization_transport_policy` / `asset_transport_policy` (03-T6): os **dois** interruptores separados (DEC-038) |
| `assets[]` (atribuições: ativo e site) | ativos não excluídos das agendas **ativas** do AGENT (ver "Atribuição" abaixo) |
| `status_schedules[]` | as de `assigned_agent_status_schedules` (ativas e as revogadas/vencidas como marca com a revisão). A `revision` da agenda **não muda** quando o endereço ou o status do ativo muda (a função devolve o mesmo número com o endereço novo, ou `revoked` e depois `active` de novo): por isso o pacote é **autoritativo** para elas no AGENT (ver abaixo) |
| `host_keys[]` | chaves `approved` dos ativos atribuídos e as 8 `revoked` mais recentes por ativo, com a `revision` da chave no SERVER; candidatas nunca |
| `credentials[]` | perfis vinculados aos ativos atribuídos: id, prioridade, `secret_revision`, vencimento do perfil; **nunca segredo, nome ou texto cifrado** |

**Não está no pacote (sem fonte de verdade ainda):** versões de modelo por hash (não há ligação ativo→modelo), ações permitidas e grants de operação (os grants são de usuários e o despachante é a 03-T13), autorizações de escrita offline com teto por tipo de ação (DEC-035/020, 02-T14) e limites por ativo/site/AGENT (hoje configuração do AGENT). O formato é protobuf aditivo: acrescentar campos não quebra a assinatura nem os AGENTs atuais.

**Atribuição.** Não existe tabela de atribuição ativo↔AGENT (a 03-T10 a registra como dívida da 03-T13). Até lá, **o AGENT serve os ativos das suas agendas de status ativas**; chaves, interruptores e referências de credencial só vão para esses ativos. Quando a 03-T13 criar a atribuição explícita, só muda a consulta do snapshot.

**Quem cria a agenda atribui o ativo (B8, dívida registrada).** Hoje a permissão de criar uma agenda de status (`agent_status_schedules`) é a de quem a cria: ao fazê-lo, ela atribui o ativo ao AGENT para efeito de chaves de host, interruptores do Telnet e referências de credencial. Isso é mais amplo do que "atribuir um ativo a um AGENT" deveria ser; a **permissão correta** (capacidade própria de atribuição ativo↔AGENT) fica para a 03-T13, junto com a tabela de atribuição.

### Tamanho medido (revisão A2)

Medido com `tests/operation_package.rs` (`the_measured_package_of_1000_2500_and_5000_assets…`, PostgreSQL descartável) para uma organização cujos ativos têm **1 agenda, 1 chave de host aprovada e 1 referência de credencial** cada, com os identificadores reais (UUID de ativo, site e perfil; 32 hexadecimais de agenda):

| Ativos | Corpo (bytes) | Quadro (bytes) | Por ativo | Montar e assinar (ms, máquina de desenvolvimento) |
|---:|---:|---:|---:|---:|
| 1 000 | 431 074 | 431 170 | 431 | 151 |
| 2 500 | 1 077 574 | 1 077 670 | 431 | 407 |
| 5 000 | 2 155 074 | 2 155 170 | 431 | 833 |

Consequência: o teto antigo de 1 MiB não comportava os 5 000 ativos que os tetos de itens prometiam (cabia ~2 430). Tetos novos, coerentes entre si: **corpo 4 MiB**, **mensagem 5 MiB** (corpo + 64 KiB de envelope, `MAX_SERVER_MESSAGE_BYTES`, configurado no cliente tonic e no servidor), 5 000 ativos, 6 000 agendas (ativas e marcas), 10 000 chaves e 10 000 referências; com identificadores UUID **todas as seções cheias ao mesmo tempo** pesam ~3,4 MiB e cabem (`the_item_ceilings_fit_the_byte_ceiling…`), e com identificadores de 64 caracteres vale o teto de bytes (que também é testado, no SERVER e no AGENT). Três organizações de 5 000 ativos no mesmo AGENT trafegam em uma sessão (3 × 2,1 MiB, um quadro cada; `package_e2e`).

### SERVER (migrações 0140 e 0141)

- `operation_package_snapshot(agent, epoch, organização, limite)` (`SECURITY DEFINER`, `search_path` fixo) é o **único** caminho do processo até esse estado: exige a sessão corrente de uma identidade ativa com vínculo à organização e devolve um documento jsonb; vínculo ou organização **inativos** dão um pacote **vazio** (autoriza nada: o AGENT cancela o que tinha, como faziam as agendas sem selo); sessão antiga ou sem vínculo: `NULL`.
- `reserve_operation_package` / `store_operation_package`, na **mesma transação** sob trava consultiva por (AGENT, organização): um pacote de conteúdo inalterado (mesmo SHA-256 do snapshot **mais o `key_id`**: trocar a chave de assinatura é conteúdo novo) e emitido há menos de 1 dia é servido **de novo** (mesma revisão e mesmos bytes); conteúdo novo, ou emissão velha (mantém a validade restante alta para quem fica online), aloca `GREATEST(revisão atual, revisão que o AGENT diz ter) + 1`. Um SERVER restaurado de um backup antigo alcança o piso do AGENT em vez de ser recusado para sempre.
- `operation_packages` (uma linha por AGENT e organização: corpo, assinatura, revisão, hash do conteúdo, validade, última confirmação): só o dono (as rotinas); **o runtime não lê nem escreve**; gatilho recusa baixar a revisão ou reescrever os bytes de uma revisão (vale para o dono também).
- `record_operation_package_ack` (só a sessão corrente do AGENT, só a revisão corrente); auditoria sem ator e sem segredo: `operation_package.issued|acked|rejected_by_agent` (a recusa repetida a cada sessão é auditada **uma vez por mudança**). Motivos: lista fechada (`malformed`, `bad_signature`, `unknown_key`, `wrong_destination`, `expired`, `time_unproven`, `not_yet_valid`, `stale_revision`, `storage_failed`; outro texto vira `unspecified`). **Uma confirmação auditada por (organização, revisão) por sessão** (B3): a sessão só registra o primeiro `PackageAck` de cada par (no máximo 256 pares), então um AGENT, ou quem tenha seu certificado, não alterna `stored` verdadeiro/falso para escrever na auditoria.
- Tetos (ver "Tamanho medido"): 5 000 ativos, 6 000 agendas, 10 000 chaves, 10 000 referências e 4 MiB de corpo; acima, **nada é emitido** (o AGENT segue com o pacote que tem) e a sessão não cai. A recusa deixa rastro (0141, revisão A2): `record_operation_package_too_large` grava `operation_package.too_large` (motivo `items` ou `bytes`, contagens por seção, tamanho; sem segredo) **uma vez por (AGENT, organização, revisão)** (a tabela `operation_package_oversize`, só do dono, guarda a última) e o SERVER escreve uma linha de log na primeira vez; o AGENT recebe `PackageWithheld{too_large}` em toda sessão. **Paginar o pacote é um desenho futuro**, necessário para atribuições acima disso (DEC-015).
- O erro de **uma** organização (`package_for` indisponível, acima do teto) vira `PackageWithheld` daquela organização e **não** derruba a sessão nem as outras (B4); `unavailable` é logado no SERVER e tentado de novo na sessão seguinte.
- A validade (45 dias) e a reemissão (1 dia) são constantes (`VALIDITY_SECONDS`, `REISSUE_AFTER_SECONDS`): o ajuste que as tornava configuráveis (`with_timing`) não tinha uso e permitiria um pacote mais curto que a autonomia offline de 30 dias (B6). O mínimo que o AGENT aceita (1 hora) é o que as rotinas SQL aceitam (B7).
- Sem chave de assinatura o SERVER sobe e opera como antes (aviso no arranque); chave presente e igual a outra chave da instalação não sobe (a verificação de independência vale agora também sem a chave de credenciais).

### AGENT (`package.rs`, migrações 0010 e 0011)

1. **Verificação** (`PackageVerifier::verify`, nada é gravado): tamanhos → `key_id` escolhe uma das até duas chaves configuradas → assinatura → destino (AGENT **e** organização do store) → campos (revisão 1..2^62, validade de 1 hora a 400 dias) → **tempo comprovado** (`TimeSource`; a validade inteira tem de estar no futuro do intervalo comprovado, sem tempo ou com intervalo que cruza o limite é `time_unproven`; emissão além do tempo comprovado + 5 min é `not_yet_valid`) → seções (tetos, ativos únicos, agenda só de ativo atribuído, tipo de chave canônico, no máximo uma aprovada por ativo e tipo, no máximo 8 revogadas por ativo, prioridade 1..100). Ativos e referências de credencial: uma entrada ruim recusa o pacote inteiro (definem o que o AGENT pode operar e o corpo assinado é guardado inteiro). **Agendas e chaves de host: erro isolado por seção (A1)** — uma agenda mal formada (organização, id, duplicata, endereço, porta, ativo não atribuído, status) é descartada e contada; uma entrada inválida na seção de chaves descarta a **seção inteira** (nenhuma chave de host vale: falha fechada). Nenhum dos dois recusa as demais seções (Telnet, política, outras agendas); `Installed::schedules_rejected`/`host_keys_dropped` e o log `package_sections_dropped` relatam. A agenda descartada que existia localmente deixa de ser atribuída (sai como qualquer agenda que o pacote não menciona).
   Só contam para o primeiro vencimento (`earliest_item_expiry`, política `organization`) os vencimentos **posteriores à emissão** do pacote (M1): uma referência já vencida quando o pacote saiu não suspende a organização para sempre; o filtro é do AGENT, não do SERVER (uma lista vazia lá seria falha aberta). O ativo que só depende dela continua parado pela decisão por ativo.
2. **Instalação atômica** (`install`): **uma** transação do SQLite da organização grava o piso/pacote, as chaves de host (`replace_delivered`) e as agendas, cada uma num ponto de salvamento. **O pacote é autoritativo para as agendas (A1)**: na mesma revisão da agenda ele substitui a configuração (endereço novo, intervalo, vencimento) e reativa sobre uma marca de revogação de revisão **igual** (o endereço saiu e voltou, o ativo foi desativado e reativado: o SERVER não muda a revisão); a revisão da agenda **mais velha** que a local, ou que a marca, continua recusada (só aquela agenda). Uma agenda trocada ou trazida de volta na mesma revisão começa logo depois da última ocorrência dessa revisão (a identidade de ocorrência é agenda+revisão+data e a data do SERVER não anda). As ocorrências em andamento da configuração antiga são canceladas. Falha de armazenamento desfaz tudo e o pacote válido anterior segue valendo; a mesma revisão com os mesmos bytes é idempotente; revisão menor, ou igual com outros bytes, é `stale_revision`. O pacote é o **retrato completo**: agenda ativa que ele não menciona sai (ocorrências em andamento canceladas, concluídas preservadas, sem marca que impeça atribuí-la de novo), chave aprovada que ele não lista deixa de existir.
3. **Piso** = `operation_package.revision` (por AGENT e organização, porque há um SQLite por organização); a linha nunca é apagada. **ACK** só depois de a transação fechar, antes dos eventos da sessão.
4. **Chaves de host (fecha a dívida M1 da 03-T5).** `host_keys` ganha `server_revision` e `package_revision`; a AAD do selo passa a ser `host-key/v2` e inclui as duas. Uma chave **aprovada ou revogada só vale se `package_revision` for a do pacote corrente** (o piso): uma linha antiga devolvida ao arquivo (aprovada que o SERVER depois revogou) tem a revisão de um pacote anterior e é ignorada; editar as colunas para parecerem atuais invalida o selo. Candidatas nunca decidem confiança e valem com qualquer revisão. `host_keys::install` segue como porta local de laboratório e grava com o piso corrente. **Linhas antigas (selo v1) deixam de abrir** (só tiram confiança; o SSH ainda não é utilizável de ponta a ponta). `known_keys` lê o piso e as linhas na **mesma transação** de leitura (B5).
   **Agendas (revisão B1, migração 0011).** `status_schedules` e `status_schedule_runs` ganham `package_revision`, que entra na AAD do selo da agenda (como nas chaves; 0, o valor de antes do pacote, deixa os bytes da AAD exatamente como eram, então as linhas antigas continuam abrindo). Só se reivindica uma agenda cujo `package_revision` é o piso: uma linha antiga (endereço antigo, selo válido) devolvida ao arquivo tem a revisão de um pacote anterior e nunca roda; editar a coluna invalida o selo. Sem isso a substituição na mesma revisão (A1) reabriria a reversão que as chaves já fecham. Cada instalação de pacote re-sela as agendas que menciona.
5. **Linha do pacote selada**: AEAD da chave da organização sobre (organização, revisão, validade, política, primeiro vencimento, SHA-256 do corpo e da assinatura). O portão do escalonador lê só o resumo e confere o selo; quem lê o corpo (`load_view`) confere também o hash. O `INSERT … ON CONFLICT … WHERE revision < ?` confere as **linhas afetadas** (B5): zero é `stale_revision` e desfaz a transação inteira (antes as chaves e agendas já regravadas ficavam e o piso não subia).
6. **Decisão local** (`gate`, `PackageView::authorize`; DEC-026/036): pacote vencido → tudo da organização para; sem tempo comprovado → para (sem renovar prazo); política `organization`: um item vencido sem renovação (agenda ativa, referência de credencial) suspende **todas** as operações da organização; política padrão: só o que depende do item (todas as credenciais do ativo vencidas suspendem aquele ativo; um ativo não atribuído nunca é autorizado). Resultados já coletados não são tocados. `run_due_tcp_statuses` chama `gate` antes de reivindicar ocorrências; `PackageView::transport_policy` devolve os dois interruptores do Telnet no formato do coletor (`TransportPolicy`) e `credential_references` a ordem de prioridade (o despachante da 03-T13 deve consultar os dois e `authorize` antes de abrir o soquete).
7. **Tempo**: `SampledClock` (amostras NTS autenticadas passadas pelo `TrustedTimeGuard` a cada leitura; amostra velha, de outro boot ou que regride não prova nada) **alarga o limite superior** pelo tempo monotônico decorrido desde a amostra mais a deriva (500 ppm, como `NtsTimeSource::sample` com amostra em cache; o inferior não muda), M2; alimenta a verificação e o monitor `run_suspension_monitor`, que registra no log, só quando muda, `operations_suspended` (motivo) / `operations_resumed`. O supervisor colhe amostras a cada 10 s; sem chave de assinatura configurada nada disso é ligado.

### Decisões de segurança para a revisão do Sênior

1. Assinatura sobre os bytes exatos do corpo com rótulo próprio, **mesma chave** Ed25519 dos pacotes de credenciais (uma chave por instalação, como na 03-T10). **Revisão M3:** o envelope leva `key_id` (SHA-256 truncado da chave pública) e o AGENT aceita até duas chaves, o que permite a rotação em 3 passos descrita em "Assinatura". Os pacotes de credenciais seguem sem `key_id`: a rotação da chave compartilhada exige tratar os dois (dívida).
2. O corpo é decodificado **sem autenticação** uma vez, só para rotear o pacote ao store da organização declarada (`routing_organization`); a verificação real (assinatura e destino) acontece no store de destino.
3. O SERVER confia em `held_revision` do hello (autenticado por mTLS e sessão) para alcançar o piso; o valor é limitado (2^61) e só move a revisão **daquele** AGENT naquela organização.
4. O piso e a linha do pacote ficam no SQLite do AGENT: **restaurar o arquivo inteiro** (piso, pacote e linhas de chave juntos) não é detectado (mesmo limite do cofre e da âncora de tempo); restaurar **linhas isoladas** é.
5. Pacote vazio para vínculo/organização inativos, em vez de ausência: o AGENT cancela as agendas e as chaves que tinha, como as agendas sem selo já faziam (agenda efetiva `revoked` quando o vínculo ou a organização não estão ativos). O trabalho **aceito** por job (DEC-070/071: segue com a autorização e a validade originais) é do despachante (03-T13) e não passa por este pacote.
6. Instalação exige validade **comprovada**: um AGENT que acabou de iniciar e ainda não tem amostra NTS recusa o pacote (`time_unproven`, o SERVER reenvia na sessão seguinte); sem pacote instalado o escalonador segue o regime anterior, com pacote instalado e sem tempo para.
7. Validade 45 dias e reemissão após 1 dia: valores **provisórios** e fixos (DEC-035/036 não fixaram números).
8. As rotinas `SECURITY DEFINER` confiam no corpo assinado que o runtime do SERVER lhes entrega (um runtime comprometido que também tenha a chave de assinatura emite qualquer pacote para os AGENTs vinculados à organização; a auditoria é melhor esforço, como na 0130).
9. ~~Um pacote acima dos tetos não é emitido sem auditoria~~ **REJEITADA pelo Sênior** (A2) e substituída: o pacote acima dos tetos é auditado (`operation_package.too_large`, uma vez por AGENT, organização e revisão), logado no SERVER e anunciado ao AGENT (`PackageWithheld`), que registra o motivo localmente.
10. (A1) O pacote assinado é **autoritativo** para as agendas que carrega, inclusive na mesma revisão; o piso do pacote protege contra a volta a um pacote velho e o selo com `package_revision` contra a volta de uma linha velha. Um pacote assinado com a chave do SERVER pode, portanto, mudar o alvo de uma agenda existente: é o que o SERVER precisa fazer quando o endereço do ativo muda.
11. (A1) Erro isolado por seção só onde é seguro: agenda e chaves de host (descartar só **reduz** o que é autorizado). Ativos e referências de credencial recusam o pacote inteiro.
12. (B2) Com chave configurada o AGENT nunca aceita agenda sem selo: um SERVER sem a chave, rebaixado ou impostor não reabre o regime sem selo. Custo: ligue a chave no SERVER antes de configurá-la nos AGENTs.
13. (B3) Uma confirmação auditada por (organização, revisão) por sessão.

### Limites e dívidas

- **Sem API de escrita** para `organization_package_policy` (escopo de expiração DEC-026): hoje só manutenção (credencial do dono do schema); falta capacidade, rota OpenAPI e tela. **Sem API de leitura** do pacote vigente (opcional no escopo; o teste lê a tabela como dono).
- O AGENT ainda **não aplica** `credential_references` (a entrega e o cofre seguem pedido a pedido da 03-T10, bloqueados pela multiplexação) nem `PackageView::authorize` no despacho (não há despachante); só o escalonador de status e as chaves de host consomem o pacote hoje.
- Candidatas e alertas de chave de host ainda não sobem pela sessão (03-T13): o SSH **não** é utilizável de ponta a ponta; o item (a) da lacuna de 03-T5 (entrega da chave aprovada por pacote assinado, com `revision` no selo e piso) está fechado aqui.
- Uma organização acima dos tetos (5 000 ativos, 4 MiB) não recebe pacote nenhum (`PackageWithheld`): paginar o pacote é desenho futuro (DEC-015).
- A rotação cobre a chave dos pacotes de operação; os pacotes de credenciais (03-T10) usam a mesma chave e ainda não têm `key_id`. Sem retenção definida para `operation_packages` (uma linha por AGENT e organização, sem crescimento) nem para `operation_package_oversize` (uma linha por AGENT e organização).
- A tabela de marcas de revogação (`status_schedule_revocations`) e as marcas no pacote (agendas revogadas ou vencidas) só crescem enquanto o SERVER guardar as agendas; o teto de 6 000 agendas as conta.
- Um erro **no armazenamento local** (não do conteúdo) de uma agenda desfaz o pacote inteiro; só os erros de conteúdo (`InvalidStatusSchedule`, `StatusScheduleConflict`) são isolados.
- Mudança de tamanho do banco do AGENT: a migração 0010 acrescenta uma tabela e o teste de capacidade `sqlite_full_is_classified…` (em `spool.rs`) passou de 32 para 64 páginas de teto.

## WEB: abas de configuração do dispositivo (03-T20)

Código: `Tarantula-WEB/app/Support/AssetConfigPanels.php` (leituras e estados), `AssetController::show`, `resources/js/Components/Assets/*`, `DiffTab.vue`, `DiffView.vue`, `lib/configView.ts`, `lib/diffView.ts`; testes `tests/Feature/AssetConfigTabsTest.php` e `tests/js/w4.test.mjs`.

- **Aba = visita Inertia** (`?tab=cadastro|configuracao|historico|diff|informacoes|interfaces`): o controlador lê só o que a aba mostra e a URL é compartilhável. Cadastro (padrão) não faz nenhuma chamada nova ao SERVER.
- **Só ids no navegador.** A comparação recebe `left`/`right` (32 hexadecimais; outro valor é ignorado); a WEB lê `versions/{v}` e `versions/{v}/content?representation=sanitized` das duas versões **do mesmo ativo** (o SERVER responde 404 para versão de outro ativo) e chama `POST /diff` com `include_patch`. A bruta nunca é comparada; a normalizada não é oferecida no diff (dívida opcional).
- **Linhas voláteis:** a opção usa `normalization.volatile_lines` dos modelos publicados que geraram as duas versões (`GET /models/{sha}`), mais os padrões digitados (até 64 de 512 caracteres, conferidos antes de chamar o SERVER).
- **Estados, nunca "vazio" no lugar de falha:** `forbidden`, `not_found`, `unavailable`, `invalid`, `too_large` (413), `budget` (422 `diff_budget_exceeded`), `busy` (429, com `Retry-After`), `not_text`, `corrupt`, `storage_unavailable`, `no_version` (nada coletado: "aguardando a primeira coleta") e `invalid_patterns`. Resposta fora da forma esperada vira `unavailable`. 401 em qualquer leitura derruba a sessão da WEB como nas demais telas.
- **Papéis:** só quem a sonda de administração (`OrganizationAdminProbe`) aponta como administrador vê Normalizada/Bruta na Configuração, com a explicação de que a leitura é auditada; a decisão continua do SERVER (URL forçada por membro volta `403`, sem texto). Hashes `raw`/`normalized` só aparecem se o SERVER os enviar.
- **Conteúdo de equipamento é dado:** o texto vai ao Vue como string e é desenhado só por interpolação (nunca `v-html`); a tela marca busca e trechos redigidos (`<redacted>`, `****`) e destaca comentários/seções por dica simples. Renderização limitada (1.500 linhas na configuração, 2.500 no diff, "mostrar mais"); busca abre linhas além do bloco.
- **ETag:** o SERVER não responde 304; a WEB repassa o ETag fraco da lista de versões e o botão "Verificar novidades" diz se algo chegou desde a abertura da aba.
- **Interfaces:** os fatos `interfaces` e `neighbors` ainda não têm formato fixo por modelo; a tabela segue as chaves recebidas (lista de mapas, mapa de mapas ou mapa de valores, até 8 colunas). Sem o fato, a tela explica a ausência.
- **Dívidas:** comparação entre dispositivos (a API só recebe textos; exigiria escolher versão de outro ativo), selo "Protegida" (campo `protected` ainda não existe no SERVER: aparece só se vier), diff da representação normalizada para administradores, desenho do cartão-resumo do mockup (uptime, CPU, vizinhos) que depende de fatos ainda não coletados, e verificação de acessibilidade automatizada (sem axe instalado).

## Catálogo inicial e evidência (03-T19)

Fontes: [DECISOES](../DECISOES.md) DEC-012, 016, 017, 038, 113, 126; seção 1 acima. Arquivos: [`Tarantula-SERVER/models/catalog/*.json`](../../Tarantula-SERVER/models/catalog) (modelos de autoria), [`models/expectations.json`](../../Tarantula-SERVER/models/expectations.json) (saídas esperadas e mapa persona↔modelo), [`models/catalog.sha256`](../../Tarantula-SERVER/models/catalog.sha256) (hashes golden). Provas: [`crates/device-model/tests/catalog.rs`](../../Tarantula-SERVER/crates/device-model/tests/catalog.rs) (sem laboratório), [`Tarantula-AGENT/tests/catalog_lab.rs`](../../Tarantula-AGENT/tests/catalog_lab.rs) (motor do AGENT contra as personas) e [`docs/desenvolvimento/lab-sim/run_model_evidence.py`](../desenvolvimento/lab-sim/run_model_evidence.py) (runner; relatório em `lab-sim/evidence/<UTC>-catalogo.json`). Nenhuma migração, dependência ou código de produto novo: o catálogo é dado, a validação e a execução são as do contrato (seção 1) e do motor (03-T4..T7).

**O catálogo descreve como coletar; não declara que coleta.** Os modelos nascem com maturidade `in_development` em todas as entradas (o documento nem pode declarar `validated_*`). Compatibilidade com equipamento real (E4/E5) não existe aqui: a única evidência produzida é E3, contra as personas **sintéticas** do laboratório, cujas fixtures **não foram conferidas** contra a documentação oficial dos fabricantes (LAB-SIMULADORES §8.5). Os comandos dos fluxos que as personas não servem vêm do conhecimento público de cada fabricante, **não foram executados** e estão rotulados abaixo.

### Modelos

| Modelo (`id`) | Família | Transportes declarados | Herda de |
|---|---|---|---|
| `cisco.ios` | `cisco-ios` (IOS / IOS-XE 17.x) | ssh, snmp | |
| `cisco.ios.telnet` | `cisco-ios` | telnet, snmp | `cisco.ios` |
| `fortinet.fortios` | `fortigate` (FortiOS 7.x) | ssh, rest, snmp | |
| `aruba.aoscx` | `aruba-aoscx` (AOS-CX 10.x) | ssh, snmp | |
| `aruba.os-switch` | `aruba-os-switch` (WB.16.x) | ssh, snmp | |
| `aruba.os-switch.telnet` | `aruba-os-switch` | telnet, snmp | `aruba.os-switch` |
| `juniper.junos` | `junos` (23.x) | ssh (chave pública), snmp | |
| `mikrotik.routeros` | `routeros` (7.x) | ssh, rest, snmp | |
| `huawei.vrp` | `huawei-vrp` (8.x) | ssh, snmp | |
| `huawei.vrp.telnet` | `huawei-vrp` | telnet, snmp | `huawei.vrp` |
| `snmp.generic` | `snmp-generic` (MIB-II, IF-MIB, LLDP-MIB) | snmp (v3, v2c) | |

Decisões de autoria (dentro do contrato; nada novo de produto):

- **Variantes são de transporte, não de firmware.** `session_init` é um só por modelo (um modelo com SSH e Telnet teria de esperar `Username:` numa sessão SSH), então o Telnet (DEC-038: opcional, desligado por padrão, habilitado por organização e ativo) é um filho que **sobrepõe por nome** todos os fluxos de sessão do pai com `transport: telnet`, troca `session_init` (login) e `transports`; fatos, redações, normalização e fluxos SNMP vêm da herança (`resolved.from` grava o hash exato do pai; `depth` 1). Variante por firmware só entra quando a evidência mostrar uma diferença de comportamento: nenhuma foi inventada. As faixas `identity.firmware` são o alvo declarado (texto opaco, em torno do que a persona simula), não compatibilidade.
- **Somente leitura.** Os fluxos usam só `show`/`display`/`get`/`/export`/`print`, `enable` e `terminal length 0` (ajuste da própria sessão). Nenhum modelo tem `actions` nem a capacidade `config.restore` (OND-04 fora de escopo). O teste `the_catalog_only_reads` impõe uma **lista de permissão** de comandos (linha inteira) e uma segunda lista de palavras de escrita; `a_write_command_in_a_read_model_is_caught` prova que `configure terminal`, `write memory`, `copy`, `delete`, `reload`, `commit`, `set`, `system-view`, `show x ; reload`, `&&`, `|` genérico e controle embutido são apontados. O validador do crate (seção 1) **não** conhece "escrita": esta política é do catálogo, não do esquema.
- **Paginação.** `terminal length 0` só no Cisco (a persona o serve). Nas demais famílias o modelo usa `paginate` com o marcador de cada fabricante (padrões que cobrem as grafias `--More--`, `-- MORE --`, `---- More ----`, `---(more)---`), porque desligar a paginação é, nesses sistemas, outro comando de sessão que as personas não implementam.
- **Fatos são escalares** (uma linha, ≤ 256 caracteres): `hostname`, `model`, `firmware`, `serial`, `sysname`... Interfaces e vizinhos são **capturas** com hash (capacidades `interfaces.collect` e `neighbors.collect`), não fatos; um parser de tabela seria outra tarefa. Fatos saem do texto **sanitizado** e, como o texto volátil é removido antes, `uptime` não é marcado como volátil onde o fato depende dele.
- **Redação por família** (`sanitization`, regras por linha): senhas e segredos de `enable`/usuários, comunidades SNMP, chaves de TACACS+/RADIUS/NTP/OSPF/BGP/ISAKMP (Cisco); `set password|passwd|psksecret|secret...` (FortiOS); `password ... ciphertext|plaintext`, `key ...` e comunidades (AOS-CX); `password manager`, comunidade e chaves de servidor (ArubaOS-Switch); `encrypted-password`, `authentication-key`, comunidade (Junos); `password=`, `secret=`, `private-key=`... (RouterOS); `local-user ... password`, `snmp-agent community`, `shared-key` (VRP). **Lista de melhor esforço**: um segredo que o modelo não conhece passa (o motor não detecta segredo novo), e um valor que atravessa linhas (chave PEM do FortiOS) não é expressável. A **chave pública** de autorização do Junos não é redigida de propósito: escondê-la esconderia, num diff, a troca de quem pode entrar no equipamento.
- **O que NÃO foi declarado.** AOS-CX REST: o `request` do modelo é sempre GET e o AOS-CX exige `POST /login` com cookie. RouterOS REST **é declarado** (GET com Basic) mas sem persona. FortiOS REST usa `Bearer` e o prefixo `/api/v2/monitor` (somente leitura). Nenhuma URL vem do conteúdo coletado.
- **Fixtures.** `fixtures[]` de cada modelo referencia, por `id` e SHA-256 do texto **normalizado para LF**, as fixtures sintéticas do laboratório (`docs/desenvolvimento/lab-sim/fixtures`); `expectations.json` mapeia `id`→arquivo. O teste falha se uma fixture mudar ou se um modelo citar uma que não usa.

### Provas sem laboratório (`cargo test -p tarantula-device-model --offline --test catalog`, 14 testes)

Os 11 modelos compilam, publicam e **reabrem** por `Published::open`; `tarantula-server models validate ARQ --lib models/catalog` devolve o mesmo hash dos golden (conferido); variantes gravam o hash exato do pai; hashes golden estáveis (`TARANTULA_UPDATE_GOLDEN=1` regrava); nenhuma maturidade além de `in_development`; referências de fixture por hash; fatos extraídos das fixtures **sanitizadas** (41 conferidos; os de `oid` ficam para o runner); redação remove todo segredo sintético das 10 configurações e, **sem as regras**, o segredo vaza (controle); detecção por `sysObjectID` reconhece a persona da própria família e não as outras, e o prompt de cada persona casa o padrão; política de somente leitura; modelos hostis derivados do catálogo são recusados: regex de programa enorme (`pattern_too_complex`), aninhamento acima do teto, lookaround, backreference, casamento vazio, chave desconhecida (no passo e no topo), `validated_simulator` declarado, segredo sem a marca `secret`, REST fora do prefixo, quebra de linha em comando, documento acima de 256 KiB, ciclo de herança, cadeia acima de 4, base ausente.

### Evidência E3 (runner)

`run_model_evidence.py` (Python `-X utf8`, biblioteca padrão; ferramenta de laboratório, DEC-012) valida o catálogo, roda `catalog_lab.rs` com `TARANTULA_TEST_REQUIRE_LAB=1` e sonda o SNMP; grava o relatório JSON. Por execução registra: modelo (`id` e hash), persona, ID SHA-256 da imagem do contêiner **que a persona de fato executa** (`podman inspect`), fluxo, SHA-256 das representações bruta/normalizada/sanitizada de cada captura, fatos, contagem de passos e páginas, resultado e `executor`. Nunca grava segredo (varredura dos valores de `secret.env` antes de gravar) nem texto coletado.

Três rótulos, e só três: `executado_em_simulador_E3` (o fluxo rodou contra a persona e a saída coube nas expectativas), `falhou` e `nao_homologado` (sem persona para o protocolo/família, ou sem execução). Nunca "compatível". Ressalvas que o relatório carrega por linha:

- **Adaptação de paginação (SSH/Telnet).** As personas paginam como filtro de linhas (escrevem o marcador **seguido de quebra de linha** e esperam uma linha do cliente); um pager de terminal deixa o marcador como linha em andamento e avança com uma tecla, e é isso que o motor modela. Sem ajuda, nenhum `config.collect` paginado é exercitável nas personas. O harness usa uma **casca de teste** (`PagerShim`) que apresenta o marcador como linha em andamento, entrega a tecla do modelo como Enter e apaga o marcador; motor e transporte são os do produto. Execuções que paginaram (`pages > 0`) ficam marcadas `adaptacoes` e **não** entram nas entradas elegíveis a `validated_simulator`. Corrigir a persona é o caminho limpo (trabalho do laboratório, não desta tarefa).
- **SNMP não passa pelo motor.** O transporte SNMP do AGENT existe mas **não está ligado ao motor** (`snmp_get`/`snmp_walk` devolvem `UnsupportedTransport`; `agent-snmp.md` §2). O runner executa os passos do modelo com o cliente Net-SNMP do laboratório (`snmpget`/`snmpwalk`, v2c e v3 authPriv SHA/AES, de dentro da rede interna: o UDP publicado não alcança o host Windows, LAB §8.4), extrai os fatos `oid` e confere detecção e valores contra as fixtures. O relatório diz isso em `executor`; SNMP **nunca** é elegível a `validated_simulator`.
- **Entradas elegíveis.** O relatório lista, **sem executar**, os comandos `tarantula-server models attach-evidence HASH --entry <transporte>/<capacidade> --kind simulator --persona ... --image-digest <ID da imagem> --result <hash do registro> --outcome passed` para as entradas em que **todos** os fluxos do modelo naquela entrada rodaram, passaram e não usaram a casca. Anexar evidência e `set-maturity` são atos do operador no registro (seção 1.7); o runner não toca em banco.

### Resultado da execução (27/10/2026 00:35 UTC; `evidence/20261027T003553Z-catalogo.json`)

Imagem `localhost/tarantula-sim-debian:1` (ID `7ba121d8…700f1d`, Podman 6.1.0), personas SSH, Telnet, REST e SNMP no ar. Validação do catálogo: 14/14. Motor do AGENT: 27 fluxos aprovados, 0 falhas. Net-SNMP: 32 aprovados (v2c e v3). Total 59 aprovados, 0 falhas, 0 não executados; 19 entradas elegíveis. "Fluxos" = exercitados / declarados para o protocolo; os não exercitados são os que a persona não serve.

| Família (modelo) | SSH | Telnet | REST | SNMP v2c | SNMP v3 |
|---|---|---|---|---|---|
| Cisco IOS/IOS-XE (`cisco.ios`, `.telnet`) | E3, 3/4 (sem `neighbors`) | E3, 3/4 | não declarado | E3 (Net-SNMP), 3/4 | E3 (Net-SNMP), 3/4 |
| FortiOS (`fortinet.fortios`) | E3 adaptação, 2/3 (sem `interfaces`) | não declarado | E3, 1/2 (sem `rest_interfaces`) | não homologado (sem persona) | não homologado |
| Aruba AOS-CX (`aruba.aoscx`) | E3 adaptação, 4/4 | não declarado | não declarado | E3 (Net-SNMP), 3/4 | E3 (Net-SNMP), 3/4 |
| ArubaOS-Switch (`aruba.os-switch`, `.telnet`) | E3 adaptação, 2/4 | E3 adaptação, 2/4 | não declarado | não homologado | não homologado |
| Junos (`juniper.junos`) | E3 adaptação, 2/5 (chave pública) | não declarado | não declarado | não homologado | não homologado |
| RouterOS (`mikrotik.routeros`) | E3, 2/4 | não declarado | **não homologado** (declarado, sem persona) | não homologado | não homologado |
| Huawei VRP (`huawei.vrp`, `.telnet`) | E3 adaptação, 3/4 | E3 adaptação, 3/4 | não declarado | E3 (Net-SNMP), 3/4 | E3 (Net-SNMP), 3/4 |
| SNMP genérico (`snmp.generic`) | — | — | — | E3 (Net-SNMP), 3/4 | E3 (Net-SNMP), 3/4 |

### Mutações (executadas; código restaurado depois)

Cada proteção foi quebrada, o teste rodado e o arquivo restaurado; "morta" = ao menos um teste falhou. **Catálogo** (`--test catalog`): comando `configure terminal` num fluxo de leitura (morta: `the_catalog_only_reads`, `a_write_command_in_a_read_model_is_caught` e golden); regra de redação de `enable` removida (morta: redação, controle de vazamento e golden); regex de fato errada (morta: fatos e golden); hash de fixture velho (morta: referências de fixture e golden). **Crate** (modelo hostil aceito = falha): `REGEX_NEST_LIMIT` 16→200, segredo sem a marca `secret` aceito, `validated_*` aceito (todas mortas por `hostile_variants_of_a_catalog_model_are_refused`). **Contra as personas** (`catalog_lab`): sem regras de redação (morta: "segredo sintético sobrou"), regex de fato errada (morta: fatos diferentes), prompt do `session_init` que a persona não mostra e marcador de página errado (mortas: `step_timeout`).

### Não provado / limites

- **Nada é compatibilidade com equipamento real.** As fixtures são sintéticas e não foram conferidas contra a documentação oficial; os regex de fatos seguem o formato das fixtures (por exemplo `Serial No.` e `Board Type` do VRP, `Product Name`/`Serial Number` no `show version` do AOS-CX, `Software revision` do ArubaOS-Switch) e podem **não** valer num equipamento real, onde o mesmo dado pode estar em outro comando (`show system`, `display esn`, `show chassis hardware`). O resultado de um fato ausente num equipamento real será `missing_facts`, não erro.
- **Fluxos não exercitados** (comando que a persona não serve): `neighbors` de Cisco, Junos, RouterOS, Huawei e ArubaOS-Switch; `interfaces` de FortiOS, Junos, RouterOS e ArubaOS-Switch; `chassis` (Junos); `rest_interfaces` (FortiOS) e os quatro fluxos REST do RouterOS; `snmp_interface_names` (a persona não serve a `ifXTable`) e os SNMP de FortiOS, ArubaOS-Switch, Junos e RouterOS. Os comandos são os conhecidos publicamente (`show lldp neighbors detail`, `show interfaces terse`, `/ip neighbor print terse`, `display lldp neighbor brief`...) e **não foram verificados**.
- **Premissas de login por família não verificadas em equipamento**: Cisco entra em modo usuário e faz `enable` (um usuário já em nível 15 cai direto em `#` e o `session_init` esperaria o prompt errado); ArubaOS-Switch real pode pedir `Username:` no `enable`; RouterOS por SSH costuma exigir o sufixo `+ct` no usuário (sem cores nem detecção de terminal), que é da credencial, não do modelo; FortiOS com banner pré-login aceitável não é tratado; VDOM é aceito no prompt do FortiOS mas não é percorrido.
- O hash de uma variante depende do hash exato do pai: mudar o pai muda o filho (esperado; o golden cobre os dois).
- Cenários de falha, concorrência e temporização não foram exercitados pelo catálogo (só a coleta feliz contra cada persona, com `settle` de 250 ms no harness).
- Os testes de laboratório pressupõem o lab no ar e o `TARANTULA_LAB_SIM_RUNTIME` de quem o subiu; sem eles pulam (e falham com `TARANTULA_TEST_REQUIRE_LAB=1`). As personas Telnet só com `TARANTULA_TEST_LAB_TELNET=1`.

## Retenção (03-T16)

Fontes: [DECISOES](../DECISOES.md) DEC-014, 025, 027, 036, 044, 067, 082, 105, 119, 127 (P-14); [roadmap](../superpowers/plans/2026-10-22-roadmap-produto-completo.md) 03-T16; seções Artefatos (03-T11) e Ingestão (03-T12) acima. Código: [`src/retention.rs`](../../Tarantula-SERVER/src/retention.rs) (motor, agendador, rotas), migração [`0170_retention.sql`](../../Tarantula-SERVER/migrations/0170_retention.sql) (a regra de exclusão vive no banco, numa função só), contrato HTTP em [`admin.openapi.yaml`](../../Tarantula-SERVER/protocol/admin.openapi.yaml), provas em `tests/retention.rs`.

**Estado.** Implementado e provado contra o PostgreSQL descartável e o armazenamento local real (artefatos enviados pelo canal da 03-T11, versões criadas pela ingestão da 03-T12). A política nasce **desligada** e sem números: nenhum valor padrão apaga dado. O agendador sobe com o `serve` quando há armazenamento de artefatos (o mesmo requisito do canal de AGENT). Nenhuma funcionalidade (diff por versão, restauração, exportação Git, job) usa ainda as referências: a tabela e a API Rust estão prontas para elas. A revisão do Sênior foi aplicada na migração `0171_retention_review.sql` (a 0170 é imutável); ver a seção "Revisão do Sênior (migração 0171)" ao fim, que prevalece onde este texto mudou.

### Semântica (DEC-027)

| Regra | Decisão |
|---|---|
| Política | Por organização: `enabled`, `max_age_days` (1–36 500) e/ou `keep_versions` (1–1 000 000); os tetos são validação, não recomendação. Sem linha = desligada. `enabled` exige ao menos um critério. Revisão otimista (`If-Match`; a primeira escrita nomeia 1 e cria a revisão 2), como a política de transporte. |
| Idade | Conta da **confirmação central** (`config_versions.created_at`), nunca do instante observado: uma sincronização tardia começa a idade quando o SERVER a confirmou (DEC-027). O horário observado fica guardado e não participa. |
| Quantidade | As `keep_versions` mais novas **de cada ativo** pela **ordem de chegada** (`sequence_number`: a ordem em que o SERVER confirmou as versões), **não** pelo instante observado: um AGENT com relógio errado não empurra para fora a versão que realmente chegou por último. Vale também para ativo excluído (DEC-027). |
| Combinação | Com os dois critérios a versão sai **somente** se a idade foi excedida **E** está fora da quantidade mantida. Com um só, esse. |
| Protegida | Uma versão protegida por administrador (`config_version_protections`) nunca sai, mesmo acima dos limites, e mantém seus artefatos. Ela ocupa vaga na quantidade se estiver entre as mais novas (a proteção não libera lugar para outra). |
| Referenciada | Versão com referência viva (`config_version_references`: `diff`, `restore`, `job`, `git_export`; sem `expires_at` dura até o dono liberar; vencida deixa de proteger) nunca sai. É a tabela mínima que as features futuras usam: `retention::hold_version` / `release_version` (API Rust; `hold` falha com `VersionGone` se a retenção chegou antes: o dono deve segurar a versão **antes** de lê-la). |
| Versão atual | A versão atual de um ativo que **não** está excluído nunca sai, seja qual for a política (idade sozinha apagaria o único backup de um equipamento que não muda). |
| Ativo excluído (DEC-119) | Dentro da janela de restauração (`inventory_settings.asset_purge_after_days`, 90 por padrão) vale como ativo vivo. **Passada a janela** vale a **mesma regra** (idade E fora da quantidade, DEC-027); o que muda é só que a versão atual deixa de ser intocável: ela sai quando todas as outras saem também, e então sai junto tudo que bloqueava `purge_deleted_assets` (projeção, fatos, coletas, artefatos, tíquetes encerrados). Consequência: **uma política com quantidade nunca esvazia o histórico** (a versão mais nova está sempre dentro da quantidade), então só uma política **só de idade** deixa o ativo purgável. O agendador chama `purge_deleted_assets` no fim de cada ciclo (e a rotina não toca ativos de organização suspensa, DEC-067). |
| Registros de coleta | As coletas que geraram versões removidas saem com elas. As coletas "sem mudança" e as falhas mais velhas que `max_age_days` (também pela confirmação central) saem por idade, exceto a **mais nova de cada ativo** (a "última coleta" nunca some). Uma política só de quantidade não as remove. |
| Pendências do AGENT | Nunca tocadas: vivem no SQLite do AGENT até o SERVER confirmar (commit do upload, recibo do evento) e a retenção só enxerga o que o SERVER confirmou. O que um relatório ainda pode precisar não é liberado (decisão 4 abaixo). |
| Carência (0171) | Uma política que **aperta** a retenção só vale após **24 horas** (`retention_policy_grace()`) da mudança: nesse prazo uma versão só sai se estiver vencida pela política nova **e** pela última que esteve em vigor durante toda a carência (`previous_*`; antes da primeira política, nada). Afrouxar não espera (o que a nova remove, a anterior já removia). O instante da mudança (`updated_at`) é do banco (gatilho `BEFORE`, `clock_timestamp()`); o aplicativo não o grava, nem as colunas `previous_*`. |
| Organizações | Políticas distintas por organização; toda rotina exige o contexto de organização da transação (`PTA20`) e filtra por ela. Organização **suspensa** não é processada pelo agendador (DEC-067) e a execução manual dá `403`. |

### Fases (retomáveis)

1. **Banco** (`purge_config_history(org, max_versions, origem)`, até 1000 versões por chamada, uma transação): percorre **só os ativos que podem ter versão vencida** (`retention_candidate_assets`: mais versões que a quantidade, ou alguma versão mais velha que a idade) em ordem de `asset_id`; por ativo, sob a trava da ingestão (`asset_configuration_state FOR UPDATE SKIP LOCKED`, e a linha do ativo `FOR NO KEY UPDATE SKIP LOCKED` quando excluído, que serializa com a restauração), trava **só as versões candidatas** (`FOR UPDATE SKIP LOCKED`: uma versão cuja proteção ou referência está sendo gravada fica para a próxima rodada, nunca é esperada), decide de novo sob as travas, remove coletas, referências e versões, anula `previous_version_id` dos sobreviventes, ajusta `versions_count` e transforma em **lápide** (`state = 'purged'`, `purged_at`) os artefatos que nenhuma versão que fica nem tíquete recente precisa (registrando em `config_artifact_purges` o que liberou, por 40 dias). Uma auditoria `retention.purged` por ativo. `r_more` diz exatamente se sobrou algo (limite, ativo travado, ativo excluído a limpar).
2. **Arquivos**: o aplicativo remove do armazenamento (`ArtifactBackend::remove`, idempotente: arquivo já ausente é sucesso) o arquivo de cada lápide e registra (`mark_artifact_files_removed`, auditoria `retention.files_removed`). Um arquivo que o armazenamento não remove **para a fase** e fica visível (`files_failed`, `complete: false`); a lápide permanece, então nada vira órfão.
3. **Lápides**: `finish_purged_artifacts` apaga as lápides cujo arquivo já saiu, com os tíquetes que apontam para elas, e os tíquetes encerrados de ativos excluídos.

Uma queda entre as fases não perde nem expõe nada: a lápide é o ponteiro do arquivo até ele sumir. A varredura de órfãos da 03-T11 (`sweep_orphans`, 8 dias) roda no fim de cada ciclo como rede de proteção (o arquivo de uma lápide é órfão para ela). Execução: `run_organization` (as três fases, limitadas por `RunOptions`: 200 versões por transação, 25 transações, 500 arquivos por rodada), `run_cycle` (todas as organizações ativas com a política ligada, depois `purge_deleted_assets`, depois `sweep_orphans`) e `run_scheduler` (a cada `TARANTULA_RETENTION_INTERVAL_SECONDS`, 60 a 604 800, padrão 3 600; a primeira rodada um minuto depois do início; valor presente e inválido impede o serviço).

### Dados (migração 0170)

`retention_policies`, `config_version_protections` (leitura: membros; escrita: administradores por RLS), `config_version_references` (só o dono; `hold_config_version` / `release_config_version` são o acesso), colunas `purged_at` / `file_removed_at` em `config_artifacts` (a lápide) e índices de apoio; RLS `FORCE` em todas. O histórico só sai dentro das rotinas: o gatilho de `config_versions` passou a aceitar `DELETE` e a anulação de `previous_version_id` somente com `tarantula.retention_purge = 'on'` (configuração local da transação, levantada pelas rotinas), o de `config_collections` ganhou o mesmo para `DELETE`, e o de `asset_configuration_state` aceita diminuir `versions_count` sob o mesmo sinal. O papel de runtime continua **sem** `DELETE`/`UPDATE` nessas tabelas: **essa é a barreira**. O gatilho é uma rede contra engano: o proprietário do esquema (a credencial de manutenção, que o aplicativo não tem) é barrado fora da rotina (`42501`) **a menos que nomeie o mesmo ajuste** (`SELECT set_config('tarantula.retention_purge','on',true)`), que não é uma chave; e o runtime que nomeia o ajuste continua sem privilégio (provado). Migração 0171: colunas `previous_*` e gatilhos `retention_policies_stamp` (`BEFORE`) e `retention_policies_audit` (`AFTER`, `SECURITY DEFINER`) em `retention_policies` (o runtime perdeu `UPDATE (updated_at)` e `INSERT` fora das colunas da política), `config_artifact_purges` (memória do que a retenção liberou), índice `config_versions_by_asset_age`, e as rotinas novas ou reescritas (`retention_candidates`, `retention_candidate_assets`, `retention_gone_leftovers`, `retention_clean_gone_asset(org, asset, limite)`, `retention_release_artifacts`, `purge_config_history`, `purge_deleted_assets`, e `ingest_config_collection`, que virou um invólucro da rotina original renomeada `ingest_config_collection_core`).

### API (sob `/api/v1`; `401` antes de tudo, depois organização `404`, capacidade `403`, só então a consulta)

| Rota | Capacidade | Resposta |
|---|---|---|
| `GET /organizations/{o}/retention-policy` | `RetentionRead` (todo membro) | política (padrão: desligada, revisão 1); `ETag` |
| `PUT /organizations/{o}/retention-policy` | `RetentionManage` (administradores) | grava com `If-Match` + `Idempotency-Key`; `400` com `errors` por campo |
| `GET /organizations/{o}/retention/estimate` | `RetentionManage` | versões, bytes lógicos, ativos e arquivos pendentes que a execução removeria agora (a mesma decisão da execução; sem efeito) |
| `POST /organizations/{o}/retention/runs` | `RetentionManage` | uma execução limitada das três fases (`complete`, `files_failed`...); `503` sem armazenamento de artefatos |
| `PUT` / `DELETE /organizations/{o}/assets/{a}/versions/{v}/protection` | `RetentionManage` | protege / libera (idempotentes por natureza; `404` para id malformado ou de outro ativo; o `PUT` exige ativo não excluído) |

Capacidades novas: `retention.read` (todo membro) e `retention.manage` (administrador da organização e global; nunca concedível a operador). `Capability::ALL` passou de 30 para 32; matriz T-04 (`tests/authorization_matrix.rs`: política e estimativa nas 7 situações; a execução e a proteção, que precisam de versões e armazenamento reais, papel por papel em `tests/retention.rs`), `tests/authorization.rs`, `tests/roles.rs` e `GET /roles` atualizados. Quem protege e desprotege, que DEC-027 deixou em aberto, são os administradores (decisão técnica registrada aqui).

### Auditoria (DEC-105; sem conteúdo)

Do usuário: `retention_policy.updated` (booleano, `max_age_days`, `keep_versions`, revisão; gravado por **gatilho no banco** a cada `INSERT`/`UPDATE` da política, com `updated_by` como ator, não pelo aplicativo), `retention.run_requested` (gravado **antes** de a execução começar, sem contagens: o que saiu está nos `retention.purged` da execução, `origin = manual`), `retention.version_protected` / `version_unprotected`; leituras do administrador global sem vínculo: `retention_policy.read`, `retention.estimated`. Do sistema (sem ator; só as rotinas do dono gravam, política própria na tabela): `retention.purged` (por ativo: `asset_id`, `versions`, `bytes`, `collections`, `artifacts`, `revision` da política, `origin` = `scheduled` | `manual`; a poda de coletas por idade grava uma sem `asset_id`) e `retention.files_removed` (`files`, `bytes`). Chaves novas em `DETAIL_KEYS`: `versions`, `bytes`, `collections`, `artifacts`, `files`, `max_age_days`, `keep_versions`.

### Decisões de segurança para a revisão do Sênior

1. **Falha fechada.** Sem linha ou com `enabled = false` a decisão devolve vazio; nenhum número tem padrão. O papel de runtime só chega à exclusão pelas rotinas, que exigem a organização do contexto e a política ligada.
2. **O que nunca sai**: atual de ativo vivo, protegida, referenciada. A decisão é uma função (`retention_candidates`) usada pela estimativa **e** pela execução, e refeita sob as travas (as versões do ativo `FOR UPDATE` esperam uma proteção ou referência em curso, cuja chave estrangeira também toma trava; uma que chegue depois falha com `23503` e vira `404` / `VersionGone`).
3. **Idade pela confirmação central**, não pelo horário observado: o relógio errado de um AGENT (DEC-036) não apaga nem preserva nada.
4. **Artefato em trânsito** (risco de perda de dado do AGENT): quando um tíquete de **deduplicação** (o AGENT recebeu o artefato como "já comitado" e liberou a sua cópia) foi emitido nos últimos 40 dias (30 de autonomia offline, DEC-014, mais os 7 do tíquete mais longo), o artefato não é liberado mesmo que a versão que o usava saia; a trava consultiva por conteúdo é a mesma da emissão e do commit do tíquete, então uma emissão concorrente espera ou já é visível. O tíquete que **criou** o artefato não conta (o relatório dele é a versão que está saindo). Um artefato que nenhuma versão jamais referenciou **não** é coletado (poderia ser um backup sincronizado cujo relatório ainda não o descreveu): vazamento conhecido, ver limites. **Rede (0171):** se mesmo assim o relatório chega depois de o artefato ter sido liberado (passada a janela de 40 dias), a ingestão não repete para sempre: registra a coleta como **falha definitiva e visível** (`artifact_purged`: estado do ativo `collection_failed`, auditoria `config.collection_failed`, evento) porque o AGENT já não tem a cópia. A memória é `config_artifact_purges` (ativo, representação, SHA-256), podada após 40 dias. **Não feito:** segurar os artefatos enquanto houver evento/recibo de ingestão pendente do ativo: o recibo do evento (`agent_event_receipts`) não guarda o ativo nem o tipo, então não há como saber, com o esquema atual, qual ativo um recibo ainda sem coleta vai atingir (dívida).
5. **Concorrência com a ingestão**: a mesma trava por ativo da ingestão; `SKIP LOCKED` (um ativo em ingestão ou em restauração fica para a próxima rodada, nunca é esperado nem partido; provado com a rotina real de ingestão em transação aberta, sem depender de intercalação); as versões candidatas são travadas `FOR UPDATE SKIP LOCKED` (uma proteção ou referência em gravação faz a versão esperar a próxima rodada); duas execuções ao mesmo tempo dividem o trabalho sem duplicar (provado); duas execuções **manuais** da mesma organização não coexistem (`409 retention_run_in_progress`, trava consultiva de transação por organização).
6. **Lápide antes do arquivo**: nenhum arquivo é removido sem a linha que o aponta e nenhuma linha some antes do arquivo.
7. **Ativo excluído** (**fechada: conservadora**, decisão do Gerente): a quantidade vale também para o ativo excluído (DEC-027: idade E fora da quantidade); só a versão atual é liberada, e apenas quando todas as demais saem e o ativo vira purgável. Uma política só de quantidade (ou idade E quantidade) nunca esvazia o histórico; só a de idade esvazia.
8. **Chamar `purge_deleted_assets` no agendador muda o comportamento**: antes ninguém a chamava e ativos excluídos há mais de 90 dias nunca saíam do banco.
9. O papel de runtime tem `EXECUTE` em `purge_config_history` **e** pode gravar a política (`INSERT`/`UPDATE` nas colunas da política, com `If-Match`): um runtime comprometido consegue **ligar** a política (ou apertá-la) e pedir a execução para a organização cujo contexto fixe. A mitigação é a **carência de 24 h** (o instante é do banco e o runtime não o recua), a **auditoria por gatilho** (`retention_policy.updated`, que o runtime não evita) e o fato de a execução só alcançar o que já está vencido e sem proteção; um papel de manutenção para a política e a execução fica como dívida. É o mesmo modelo de confiança da ingestão.
11. **Carência de 24 h para uma política mais severa** (M1): `retention_policy_grace()`; a política anterior que vale na comparação é a última que esteve em vigor durante toda a carência (mudar de novo dentro do prazo não encurta a espera); `clock_timestamp()` e não `now()` porque o início da transação o chamador pode segurar aberto; a comparação vale também para a poda de coletas (maior das duas idades; sem idade em qualquer delas, nada).
10. **Auditoria sem conteúdo**: contagens, ids de ativo e a revisão da política; o teste varre a trilha atrás do segredo das configurações.

### Provas

`tests/retention.rs` (**41 testes** após a 0171; PostgreSQL descartável, `TARANTULA_TEST_REQUIRE_DB=1`; armazenamento local real; versões criadas pelo caminho real de upload e ingestão e envelhecidas por SQL do dono): política desligada ou ausente; idade sozinha (e a versão atual de um ativo vivo); quantidade sozinha; idade **E** quantidade (a versão antiga dentro da quantidade fica; a fora da quantidade e nova fica); sincronização tardia; protegida (API, auditoria, desproteger); referenciada (segura, libera, vence, `VersionGone`); artefato compartilhado com versão que fica; artefato em trânsito e reutilizado por deduplicação; estimativa igual ao efeito e sem efeito; queda após a fase do banco e arquivo que falha (retoma, nada órfão); arquivo ausente e varredura de órfãos; limite de lote; consistência ao redor da versão removida (cadeia, coletas, contagem, API de leitura); concorrência com ingestão e duas execuções simultâneas; proteção em curso durante a execução; isolamento entre organizações e `PTA20` em todas as rotinas; ativo excluído (esvazia e passa a ser purgável; protegida o segura; exclusão recente vale como viva; só falhas e upload sem relatório); poda de coletas por idade; ciclo e agendador reais (parada por sinal); auditoria; política (matriz, validação por campo, `If-Match`, idempotência); estimativa, execução e proteção por papel (suspensa `403`); papéis do aplicativo e o próprio dono barrados fora da rotina. Também: `--lib retention` (intervalo do agendador), `--test authorization_matrix` (+3 endpoints), `--test authorization`, `--test roles`, `--test contract`, `--test migrations_checksums`, `--test audit_read` e o lint `tools/openapi_lint.py` (0 violações). **Mutações** (uma proteção quebrada por vez, a suíte rodada, a alteração revertida; 22 no SQL e 8 no Rust): 27 mortas — E no lugar de OU entre idade e quantidade, proteção, referência e referência vencida ignoradas, atual de ativo vivo sem proteção, idade pelo horário observado, filtro de organização, política desligada ainda aplicada, artefato liberado com versão que o usa, tíquete de deduplicação recente ignorado, lápide apagada antes do arquivo, piso de quantidade em ativo excluído, atual do excluído sem as demais, purga sem auditoria, organização suspensa agendada, espera pela proteção em curso, poda de coletas sem filtro de resultado / sem a mais nova / sem idade, resíduos de ativo excluído ignorados, falha de arquivo contada como sucesso, capacidade de leitura bastando em cada uma das cinco rotas de administrador, critério obrigatório removido. **Sobrevivem três, todas camadas redundantes**: a verificação de organização em `purge_config_history` e em `retention_estimate` (a mesma checagem se repete em `retention_candidates`, que ambas chamam) e o filtro de organização do `DELETE` de proteção (o manipulador confere antes que a versão é do ativo da organização e a RLS só admite o administrador dela).

### Limites conhecidos e dívidas

- **Artefatos nunca referenciados** (o upload feito e o relatório que nunca veio, ou o de uma coleta "sem mudança" que subiu cópia nova da bruta) não são coletados: o risco de apagar um backup sincronizado que o relatório ainda não descreveu pesou mais que o vazamento. Achá-los: `config_artifacts` comitados sem versão que os use e sem tíquete de deduplicação recente. O artefato segurado por um tíquete de deduplicação recente cuja versão saiu também não é revisitado depois dos 40 dias.
- Os tíquetes encerrados de ativos **vivos** não são podados (fora do que DEC-027 define).
- Relatório em trânsito (M4): segurar os artefatos enquanto há evento/recibo pendente exige ligar o recibo ao ativo (o recibo não o guarda); hoje a rede é o tíquete de deduplicação (40 dias) e, depois dele, a falha definitiva `artifact_purged`. Um relatório assim perde a configuração que descrevia (o AGENT já soltou a cópia); a coleta seguinte a recria.
- As coletas de um ativo excluído são apagadas por lote (o mesmo limite da execução) e a limpeza continua na rodada seguinte; as coletas de uma versão removida saem todas na mesma transação (uma versão tem uma coleta `changed` e as `unchanged` que a confirmam: sem limite próprio).
- Um papel de manutenção que ligue e execute a retenção no lugar do runtime (decisão 9) e o encadeamento do `retention.run_requested` com o resultado da execução (hoje as duas pontas se ligam pelo `origin = manual` e pelo tempo) ficam como dívida.
- Desempenho (0171, M5): a decisão olha só os ativos que podem ter versão vencida e a execução os percorre por `asset_id`; o custo é proporcional às versões desses ativos, não ao total. Medição de um teste (não é capacidade nem SLA; Windows 11, PostgreSQL 18.6 em contêiner, banco local): 21 000 versões em 300 ativos (200 com 100 versões, 100 com 10; idade 30 dias E quantidade 50), 10 000 versões removidas em 2 execuções (~2,6 s), uma execução sem nada vencido em ~7 ms. A suíte registra o tempo e não o afirma.
- Um relatório reapresentado **depois** que a coleta que o registrou foi podada (a coleta é a prova de repetição) é tratado como novo; a idade mínima de um dia e a janela de reentrega do AGENT/broker limitam o risco.
- A versão devolvida pela API de leitura não diz se está protegida e não há listagem de proteções (a rota de leitura é da 03-T12); sem retenção por tamanho de disco, só por idade e quantidade; sem retenção dos demais dados (auditoria, logs), conforme DEC-027.
- Restaurar um ativo cujo histórico já saiu devolve um ativo sem histórico; os 90 dias de DEC-119 são o prazo para decidir.
- As referências (`hold_version`) ainda não têm quem as use: diff por versão, restauração (OND-04), exportação Git (DEC-037) e jobs devem segurar a versão **antes** de lê-la e liberar ao fim.
- Só Windows 11 e o PostgreSQL 18.6 do laboratório foram executados; Linux e Windows Server não. Backend S3 (03-T18): a mesma interface `remove` e o desenho de lápide servem.
- O agendador só sobe com o armazenamento de artefatos configurado; organização suspensa mantém as lápides pendentes até ser reativada.

## Jobs e coleta (03-T13)

Fontes: [DECISOES](../DECISOES.md) DEC-014, 015, 025, 036, 038, 067, 070, 071, 074, 124, 126 (#4), 127; [ARQUITETURA](ARQUITETURA.md). Código: SERVER [`src/collections_api.rs`](../../Tarantula-SERVER/src/collections_api.rs) (aceite, leitura, cancelamento), [`src/dispatch.rs`](../../Tarantula-SERVER/src/dispatch.rs) (despacho por lease e fencing, encerramento, supervisor), migração [`0160_collection_jobs.sql`](../../Tarantula-SERVER/migrations/0160_collection_jobs.sql), protocolo 1.4 em [`protocol/agent_session.proto`](../../Tarantula-SERVER/protocol/agent_session.proto) (gerado de novo) e `protocol/admin.openapi.yaml`; AGENT [`src/jobs.rs`](../../Tarantula-AGENT/src/jobs.rs), migração `0012_agent_jobs.sql`, ligações mínimas em `session.rs`, `runtime.rs`, `supervisor.rs`, `credential_bundle.rs`. Provas: `Tarantula-SERVER/tests/collections_api.rs`, `tests/dispatch.rs`, `Tarantula-AGENT/tests/jobs_e2e.rs` (SERVER real, AGENT real, PostgreSQL descartável, simuladores do laboratório).

### Decisões de desenho

- **D1. Atribuição ativo↔AGENT sem tabela nova.** O AGENT só recebe job de ativo que **serve agora**: agenda de status ativa e não vencida, identidade e vínculo ativos, organização ativa e ativo utilizável (`agent_serves_asset`, a mesma base do pacote de operação da 02-T13). A dívida "capacidade própria de atribuição" (B8) continua aberta.
- **D2. A validade do job é do SERVER.** É o fim da janela do grant (`authorized_until`, relógio do banco). O AGENT confere a sua própria visão (tempo comprovado, pacote) **antes** de abrir o soquete, mas nunca amplia o que o SERVER autorizou.
- **Sessão curta, despacho por puxada.** O despacho não abre canal novo: roda dentro da sessão de sincronização (1.4, aditivo). O AGENT pergunta (`JobPoll`), recebe `JobAssignment` (ativo, endereço, modelo canônico, fluxo, âncora TLS **do ativo** (vazia se o ativo não tem âncora aprovada), `fencing_token`, validade; a porta é a do modelo ou o padrão do protocolo, escolhida pelo AGENT) e responde `JobStart`/`JobProgress`/`JobFinish`; pedidos de ticket de artefato e de credencial viajam no mesmo canal. Teto de `MAX_JOB_FRAMES` (4 096) quadros de job por sessão.

### API (OpenAPI; lint sem violações)

| Operação | Regra |
|---|---|
| `POST /organizations/{o}/collections` | `Idempotency-Key` obrigatório; corpo estrito (`model_sha256`, `flow`, `asset_id` **ou** `filter{site_id,tag,status,asset_ids}`; **sem** porta e **sem** âncora TLS: um corpo que traga qualquer das duas é recusado); `202` só depois de o pedido, os jobs, a auditoria e os eventos `job.accepted` estarem na **mesma transação** (DEC-071); repetir a chave e o corpo devolve o mesmo recibo, **mesmo depois de o grant vencer** (a repetição de um pedido já aceito não cria nada; a decisão de leitura `CollectionRead` precede a de `CollectionRun`) |
| `GET /organizations/{o}/collections` e `/{c}` | pedidos com estado e andamento de cada job; para job que não foi entregue, o **motivo da espera** (`organization_suspended`, `asset_unavailable`, `no_agent_assigned`, `agent_offline`, `awaiting_agent`) |
| `POST /organizations/{o}/collections/{c}/cancel` | quem pediu ou quem tem `PolicyManage`; cancela o que não começou e pede ao AGENT que pare o que roda; repetir é inofensivo |
| `GET`/`PUT`/`DELETE /organizations/{o}/assets/{a}/rest-trust` | **âncora TLS do ativo REST** (pino SHA-256 do certificado; nenhuma CA é confiada): só administrador (`HostKeyRead`/`HostKeyManage`, a mesma decisão das chaves SSH), `Idempotency-Key`, `If-Match` para trocar ou aprovar de novo (`428`/`412`), auditoria `asset.rest_trust.updated` / `.revoked`. Presa ao endereço de gestão em que foi aprovada |

Códigos de erro estáveis: `model_not_found`, `model_invalid`, `flow_not_collectable`, `no_collect_flow`, `transport_unsupported`, `telnet_not_enabled`, `no_assets_match`, `batch_too_large`, `asset_unavailable`, `collection_in_progress`, `nothing_to_collect`, `too_many_open_jobs`. Limites **provisórios** (DEC-015/127, nenhuma capacidade afirmada): 200 ativos por pedido, 1 000 jobs abertos por organização, 16 KiB de corpo, página de 25 (máximo 100). Capacidade nova de leitura: `Capability::CollectionRead` (a 03-T13 levou `Capability::ALL` de 30 a 31; hoje são 33, as outras duas vêm de outras trilhas; a revisão não criou capacidade: a âncora usa `HostKeyRead`/`HostKeyManage`).

### Autorização

`CollectionRun` exige **grant com escopo e validade para todos os papéis** (DEC-126 #4), inclusive Administrador global e da organização. A decisão é por ativo; se um ativo do lote não está coberto, **o pedido inteiro é recusado** (sem aceite parcial). Os **ativos são travados antes de qualquer decisão** (`FOR NO KEY UPDATE`, por `id`, na própria leitura dos candidatos: site, etiquetas e endereço não mudam entre a decisão e o commit; quem move o ativo espera, ou nós esperamos e lemos o site novo) e o grant é decidido de novo **por ativo** sobre a linha travada; a trava do grant vem depois (ordem fixa). Organização suspensa não aceita trabalho (`403`), mas suspender depois nunca cancela o que foi aceito (DEC-070/071).

### Banco (migração 0160)

- `jobs` ganha `asset_id`, `collection_id`, `agent_instance_id`, `authorized_until`, `grant_id`, `closed_reason`; o gatilho `jobs_collection_guard` torna imutáveis ativo, pedido, validade e grant, e só deixa o AGENT mudar na entrega (portador = hexadecimal do AGENT, ficha +1). Índice único: **uma coleta aberta por ativo**. `collection_requests` (RLS FORCE, congelada após inserir).
- Rotinas `SECURITY DEFINER` com `search_path` fixo e elevação restrita à transação: `agent_job_session` (sessão e vínculo correntes), `agent_serves_asset`, `dispatch_candidates` (`FOR UPDATE SKIP LOCKED`, `authorized_until > now`, nunca `uncertain`), `dispatch_model`, `job_wait_reason`, `expired_collection_jobs` e `issue_job_artifact_ticket` (PTA29: unidade, ativo, AGENT, estado `running`, `fencing_token` e lease **vigentes**; a organização não precisa estar ativa).
- Auditoria de sistema (`actor` nulo) só para `job.expired` e `job.stale_report`.
- `config_collections` ganha `observed_skewed` e o gatilho `config_collections_job_guard` (PTA28): o relatório tem de ser do ativo do job, do AGENT da lease e da tentativa corrente (`<job>:<tentativa>`).

### Execução e encerramento

- **Fencing.** Toda chamada nomeia (job, ficha); portador ou ficha que não são os correntes respondem `Stale` e o AGENT para. O resultado de lease antiga é recusado e deixa `job.stale_report`.
- **No máximo uma vez, visível.** Job iniciado cuja lease acaba vira `uncertain` pelo supervisor e **nunca** é redespachado; só uma pessoa decide (`resolve_uncertain`, nova tentativa). Job entregue e não iniciado é entregue de novo quando a lease acaba. Ao reiniciar, o AGENT marca como incertos os jobs `started` que um processo morto deixou.
- **Autocerca no AGENT.** Prazo monotônico (`lease − margem`) que só as renovações do SERVER movem: AGENT sem contato para por conta própria antes de o SERVER poder redespachar.
- **Resultado** entra pela ingestão da 03-T12 na **mesma transação** que fecha o job, depois do commit dos artefatos (`Pending` enquanto faltarem; nada é escrito). Falha de coleta (autenticação, disco cheio, artefato corrompido) fecha o job como falha e marca o ativo `collection_failed`; nunca vira sucesso.
- **Relógio atrasado** (`observed_skewed`): o instante informado só vale se não for anterior à entrega menos a tolerância (300 s); senão o relatório é ordenado pela chegada e a linha avisa.
- **AGENT.** `JobSync::drive` na sessão: recuperar, descarregar (renovar, tickets, enviar, encerrar), renovar o que roda, puxar e iniciar. Antes de abrir o soquete: juiz da autorização (validade do job pela hora comprovada), `PackageView::authorize` e `transport_policy` do pacote, hash do modelo e coerência fluxo/transporte; a credencial vem do cofre da organização (pedida ao SERVER só se faltar); a chave de host aprovada vem do pacote; REST fixa o certificado e usa a `TimeSource` do AGENT. Código de falha fechado: nenhum texto do equipamento vira motivo. Conteúdo do equipamento é dado.

### Decisões de segurança para a revisão do Sênior

1. A autorização é **por ativo** e **para todos os papéis**; recusa tudo se um ativo não estiver coberto. A janela do grant vira `authorized_until` e é imutável no banco.
2. O despacho só entrega ativo que o AGENT serve agora (atribuição derivada do pacote); sem isso o job espera com motivo visível.
3. **Portador sempre da sessão autenticada**, nunca um campo do quadro; ficha de fencing em toda chamada, conferida de novo no banco para o ticket de artefato (o ativo vem do job, não do AGENT).
4. Job iniciado nunca é redespachado; incerto só por decisão humana, como **nova tentativa**.
5. O relatório é do ativo, do AGENT e da tentativa do job (gatilho no banco e checagem em Rust, duas camadas).
6. Suspender a organização não cancela o aceito; ela só deixa de **aceitar** e de **entregar** o que não saiu (pacote vazio). Validade original preservada.
7. Cancelar é idempotente e restrito (quem pediu ou gestor de política); o AGENT fecha como cancelado.
8. O AGENT consulta pacote, política de transporte e autorização **antes** de conectar; Telnet só com os dois interruptores; sem tempo comprovado não inicia.
9. Nenhum segredo em log, argv, auditoria, linha local ou resposta (teste de vazamento de ponta a ponta).
10. O gatilho `jobs_collection_guard` impede que a conta do runtime (e, provado, o proprietário do schema) reescreva ativo, validade ou grant de um job aceito.
11. (Revisão) A âncora TLS do REST é dado do ativo, definido só por administrador e presa ao endereço; um pedido não a traz e a troca de endereço a revoga.
12. (Revisão) Um job nunca começa depois da autorização com que foi aceito (SERVER e AGENT, duas camadas no banco).
13. (Revisão) O relatório tardio só é aceito do mesmo AGENT com a mesma ficha, para job incerto nunca redespachado; nada roda de novo.
14. (Revisão) Um job em execução tem teto de duração e um relatório que nunca será aceito fecha o job como falha certa.

Contagem: 14 decisões (10 da entrega + 4 da revisão).

### Revisão do Sênior (migração 0161)

A 0160 é imutável; o que segue está em `0161_collection_jobs_review.sql`, `src/rest_trust.rs`, `src/dispatch.rs`, `src/collections_api.rs`, `src/jobs.rs` e, no AGENT, `src/jobs.rs`, `src/artifact_store.rs`, `src/supervisor.rs`.

| Item | Decisão e prova |
|---|---|
| A1 (alta) | A âncora TLS do REST é **dado do ativo**, definido só por administrador (`PUT/GET/DELETE .../rest-trust`, tabela `asset_rest_trust` com RLS FORCE, presa ao `management_ip` aprovado). `dispatch_candidates` entrega ao AGENT a âncora do ativo (aprovada **e** do endereço atual) ou nada; sem âncora o job REST **falha cedo** com `rest_trust_missing`, nunca "qualquer certificado". Mudar `assets.management_ip` (quem editar o ativo: operador, importação, console) **revoga** a âncora por gatilho do proprietário (`asset.rest_trust.revoked`); o administrador aprova de novo. A porta deixa de vir do pedido (modelo ou padrão). Testes: o cenário do Sênior (operador troca o IP, não consegue levar pino próprio, a credencial **não sai**), âncora revogada ou de outro endereço não é entregue, e o AGENT real recusa sem âncora e com pino errado. |
| M1 | `authorized_until` impede o **início**: o `UPDATE` de `Start` exige a validade (`Expired`) e o gatilho `jobs_collection_guard` recusa `running` depois dela (até para o proprietário); o AGENT julga a autorização **de novo** logo antes do `JobStart`. |
| M2 | `expired_collection_jobs` lista o job entregue com cancelamento pedido e lease vencida (`cancel_unanswered`); o supervisor o fecha como `cancelled` (`closed_reason`). Job `running` nessa situação continua indo a `uncertain`. |
| M3 | TOCTOU: os ativos são travados na leitura dos candidatos e o grant é decidido por ativo com a linha travada (teste de corrida: o administrador move o ativo de site com o pedido esperando; por `asset_id` e por filtro). |
| M4 | Opção (b): o relatório **tardio do MESMO AGENT, com a ficha de fencing corrente**, para job `uncertain` **que nunca foi redespachado**, é aceito e fecha o job (`accept_late_job_report`, rotina do proprietário que o gatilho `jobs_guard` reconhece por ajuste local à transação; nenhuma pessoa é registrada; auditoria `job.late_report`); o bilhete de artefato do job incerto é emitido ao mesmo AGENT/ficha e a renovação responde "OK, sem lease" (`lease_seconds = 0`). Outro AGENT, outra ficha, decisão humana já tomada ou nova tentativa já entregue: `Stale`. At-most-once preservado: nada roda de novo. No AGENT, `JobConfig::sync_interval` (o do laço): lease menor que intervalo + margem **recusa o job** (`sync_interval_exceeds_lease`, nada tocado, registro em log). Teste: SERVER ausente por mais que a lease, o resultado é entregue uma vez. |
| M5 | Esclarecimento de DEC-025 para jobs (a DEC é do Gerente): artefato `pending` de job que o SERVER já fechou (`reported`, ou `stopped` = "a lease não é sua"/relatório recusado) **não é resultado pendente de sincronização**: o job é o registro. O AGENT os apaga **depois** do reconhecimento (e de novo ao reiniciar: `release_closed` na sessão); cópias parciais de uma coleta que falhou na gravação saem na hora (nenhum relatório as nomeia). Nunca antes do reconhecimento; `committed` não é tocado (retenção local). Teste: três jobs cancelados depois da coleta, nada pendente e nenhum arquivo no disco. |
| M6 | Relatório recusado de forma **definitiva** (parse, ativo/tentativa/job que não conferem, PTA25/27/28, artefato liberado) com resultado `completed`/`failed`: o job fecha `failed` / `report_rejected` em transação nova (a lease continua conferida). Teto de duração de um job em execução: `tarantula.max_collection_job_seconds()` = **3 600 s, provisório**; o gatilho recusa renovar a lease depois dele (uma lease `Pending` eterna não se renova além do teto) e o supervisor torna o job `uncertain` (`max_duration`; a nova tentativa espera a lease). |
| B1 | Gatilho de imutabilidade provado também com o **proprietário do schema** (`the_guard_of_a_job_holds_even_against_the_owner_of_the_schema`). |
| B2 | Varredura de vazamento: o teste de ponta a ponta varre **fatos, coletas, versões, ativos de fato e metadados** no SERVER e o **conteúdo** dos três artefatos no AGENT (nenhum guarda a senha que o equipamento imprimiu). |
| B3 | `job.stale_report` só se o job existe **e é do AGENT da sessão**; `job_id` com mais de 64 caracteres é `Rejected` em todos os quadros. |
| B4 | A junção do resultado de um job exige também `job_id` e `asset_id`. |
| B5 | Resolvido em A/M1: repetir a mesma `Idempotency-Key` devolve o recibo mesmo com grant vencido. |
| B6 | Só o índice único de coleta aberta vira `409 collection_in_progress` (`JobError::Conflict`); outras falhas do `INSERT` viram `503`/`Invalid`. |
| B7 | Teto de 1 000 serializado por uma trava consultiva por organização (teste com duas requisições concorrentes no teto: uma entra, uma é `409`). |
| B8 | O supervisor registra o erro de cada job e segue para o próximo; só falha a passada que não consegue listar o que venceu. |
| B9 | Chaves de assinatura que não verificam credenciais no AGENT têm erro e código de saída próprios (`PackageKeys`, 3: configuração inválida), não o da fonte de tempo. |
| B10 | `Capability::ALL` = 33 (não 31) e as contagens acima. |
| B11 | `dispatch_candidates` lê a atribuição em **uma** consulta (sem `agent_serves_asset` por linha), `job_wait_reason` é uma consulta, índices `jobs_open_authorization` e `jobs_running_since`. Volume medido (não afirmado), PostgreSQL 18.6 do laboratório, Windows 11: cinco pedidos de 200 ativos (1 000 jobs abertos) aceitos em ~0,5 s cada, leitura de um pedido de 200 jobs em ~45 ms, uma consulta de despacho com 1 000 jobs abertos em ~20 ms (teste `a_thousand_open_jobs_...`, `-- --nocapture`). |
| B12 | `dispatch.rs` usa `tarantula_device_model::{hex, decode_sha256}`; os quatro ramos do teto de quadros viraram um. |
| B13 | Dívida: não há ligação ativo→modelo (o pedido nomeia o modelo) nem porta por ativo; a ligação ativo→modelo é decisão futura. |

**Risco residual registrado (Telnet).** O Telnet não autentica o servidor **por desenho** (DEC-038: desligado por padrão, habilitado por organização e por ativo): quem muda o endereço de um ativo com Telnet habilitado recebe a credencial da conexão. Mudar o endereço não é bloqueado nem revoga nada (não há âncora a revogar); o limite é a dupla chave de habilitação, a permissão de editar o ativo e a trilha de auditoria. Para SSH vale a chave de host aprovada; para REST, a âncora acima.

**Mutações da revisão** (uma proteção quebrada por vez, os testes de `dispatch` e `collections_api` rodados, o defeito desfeito; 13 mutações, todas mortas): âncora entregue para outro endereço (A1), depois de revogada (A1) e sem revogação por troca de endereço (A1); gatilho que deixa iniciar depois da autorização e `Start` que não olha a validade (M1); cancelamento sem resposta nunca fechado (M2); ativos sem trava, por id e por filtro (M3); relatório tardio de outro AGENT e de outra ficha (M4); lease renovada além do teto e supervisor que ignora o teto (M6); relatório recusado que deixa o job rodando (M6).

### Provas

`tests/collections_api.rs` (aceite, idempotência, grant por ativo, lote, limites, suspensão, cancelamento, isolamento), `tests/dispatch.rs` (atribuição, fencing, at-most-once, ticket, relatório, relógio) e `tests/jobs_e2e.rs` (SSH e REST de laboratório, autenticação errada e credencial ausente, SERVER ausente, AGENT calado, reinício, lease perdida, cancelamento, suspensão, duas organizações, disco cheio, artefato corrompido, pacote e autorização, vazamento). Mutações dirigidas às proteções acima são listadas no relatório da entrega.

### Limites e dívidas

- Valores provisórios: lease 120 s, 8 ofertas por consulta, tolerância 300 s, 200 ativos por pedido, 1 000 jobs abertos.
- Não há ligação ativo→modelo: o pedido nomeia o modelo (`model_sha256`) e não há porta por ativo (a do modelo ou o padrão). A âncora TLS do REST já é do ativo (revisão). A ligação ativo→modelo é decisão futura.
- Teto de 3 600 s de duração de um job em execução e o intervalo de sincronização do AGENT contra a lease (120 s) são provisórios; AGENT com intervalo acima de lease − margem recusa jobs (documentado no relatório da entrega).
- A capacidade própria de atribuição ativo↔AGENT (B8) segue pendente; o filtro por site/etiqueta/estado depende do cadastro atual.
- A decisão sobre job `uncertain` existe só como rotina interna (`resolve_uncertain`); API/CLI para pessoas ainda não foi exposta.
- Fila grande por AGENT (milhares de ativos) e paginação de ofertas não foram medidas.
- Não executados nesta entrega: suítes de outbox/NATS, teste de atualização de sites e a suíte inteira do workspace.

### Revisão do Sênior (migração 0171)

A 0170 é imutável; tudo abaixo está em `0171_retention_review.sql` (rotinas substituídas com `CREATE OR REPLACE`, uma tabela, três colunas, dois gatilhos, um índice) e em `src/retention.rs`.

| Item | Decisão e prova |
|---|---|
| A1 | `keep_versions` vale também para ativo excluído; só a versão atual é liberada quando todas as demais saem. Teste: quantidade sozinha remove as duas mais antigas e preserva a mais nova; idade E quantidade nunca esvazia; só idade esvazia e o ativo vira purgável. |
| M1 | Carência de 24 h para política mais severa (decisão 11); `updated_at` por gatilho `BEFORE` (`clock_timestamp()`); `retention_policy.updated` por gatilho `AFTER` (ator = `updated_by`). Testes: primeira política sem efeito até a carência; apertar 60 para 20 dias remove só o vencido nas duas; mudar de novo não encurta; o aplicativo não grava `updated_at`/`previous_*`/`revision` no `INSERT` nem no `UPDATE` (`42501`) e nem o proprietário consegue (o gatilho sobrescreve); a auditoria sai do banco (uma por mudança, sem duplicata do aplicativo). |
| M2 | `purge_deleted_assets` só toca organização ativa. Teste: suspensa mantém o ativo, ativa o apaga. |
| M3 | Quantidade pela ordem de chegada. Teste: uma versão que chega por último dizendo ter sido observada em 1970 fica dentro de `keep_versions = 1`. |
| M4 | (a) Invólucro de `ingest_config_collection`: `PTA23` + artefato liberado pela retenção (memória `config_artifact_purges`) vira coleta **falha** `artifact_purged` (não erro de retry); um artefato nunca enviado continua `ArtifactsPending`. (b) **não feito** (limites). Teste: relatório com artefato liberado e lápide já removida vira falha visível (status `collection_failed` do ativo, auditoria, repetição = replay); relatório sem upload continua retentável. |
| M5 | Pré-filtro por ativo (`retention_candidate_assets`) e cursor por `asset_id`; só as versões candidatas travadas (`FOR UPDATE SKIP LOCKED`). Teste de volume (limites). |
| B1 | Texto e teste: o proprietário com o ajuste consegue apagar; a barreira são os `GRANT`s; o runtime que nomeia o ajuste continua barrado (`42501`). |
| B2 | As referências das versões condenadas saem antes do `DELETE`, com um `moment` só por chamada; a limpeza das vencidas das que ficam é ao fim. Teste: referência vencida de uma versão vencida não bloqueia a execução. |
| B3 | `retention.run_requested` antes de rodar; trava consultiva de transação por organização (`409 retention_run_in_progress`, liberada pelo rollback se o pedido for cancelado). Teste: o pedido recusado é auditado e não remove nada. |
| B4 | `r_more` exato (testes: limite igual ao que está vencido não é "mais"). |
| B5 | `retention_clean_gone_asset(org, ativo, limite)` apaga coletas e libera artefatos por lote e diz se terminou. Teste: 25 coletas, limite 10 (10, 10, 5). |
| B6 | Teste determinístico: a rotina real de ingestão com a transação aberta; a execução não espera, não toca o ativo, diz `complete: false`; depois leva o ativo. |
| B7 | Dívidas acima (relatório em trânsito, papel de manutenção, encadeamento do `run_requested`). |

**Mutações da revisão** (uma rotina da 0171 redefinida com o defeito, os testes que a pegam rodados, a rotina restaurada; 18 mutações, todas mortas): quantidade ignorada para ativo excluído (A1); carência ignorada na primeira política (nas duas camadas, `retention_candidates` e `retention_candidate_assets`: cada camada sozinha sobrevive porque a outra a cobre), ignorada em relação à política anterior, e a poda de coletas dentro da carência (M1); `updated_at` deixado ao chamador, `previous_*` escolhido pelo chamador, gatilho de auditoria mudo (M1); organização suspensa purgada (M2); quantidade pelo instante observado (M3); invólucro que repete para sempre, e a retenção que esquece o que liberou (M4); pré-filtro estrito demais (M5); espera por versão travada e por ativo em ingestão (B6); referências das versões removidas mantidas (B2); `r_more` sempre verdadeiro (B4); limpeza sem limite (B5); trava de execução manual removida (B3, no Rust). Não há teste que prove o pré-filtro **barato** (só que não perde nem acrescenta ativos): o custo é medido, não afirmado.

## Exportação Git (03-T17)

Fontes: [DECISOES](../DECISOES.md) DEC-037, 044, 105, 127 (P-31: o Git recebe **apenas** conteúdo sanitizado); [ARQUITETURA](ARQUITETURA.md) (Retenção central e exportação Git); seções Credenciais (03-T9), Chaves de host (03-T5), Ingestão (03-T12) e Retenção (03-T16) acima. Código: [`src/git_export.rs`](../../Tarantula-SERVER/src/git_export.rs) (motor, fila, agendador), [`src/git_export/api.rs`](../../Tarantula-SERVER/src/git_export/api.rs) (rotas), [`remote.rs`](../../Tarantula-SERVER/src/git_export/remote.rs) (o que se aceita de um administrador e os caminhos escritos), [`process.rs`](../../Tarantula-SERVER/src/git_export/process.rs) (o processo `git`), [`scan.rs`](../../Tarantula-SERVER/src/git_export/scan.rs) (varredura de segredo); migração [`0190_git_export.sql`](../../Tarantula-SERVER/migrations/0190_git_export.sql); contrato HTTP em [`admin.openapi.yaml`](../../Tarantula-SERVER/protocol/admin.openapi.yaml); provas em `tests/git_export.rs` e nos testes unitários dos quatro módulos.

**Estado.** Implementado e provado contra o PostgreSQL descartável, o armazenamento local real e o binário `git` real, com repositórios **bare locais em diretório temporário** (`file://`, só no construtor de teste): nenhum remoto real foi contatado. **Não provado:** conexão SSH e HTTPS reais (os comandos e o ambiente são provados; o transporte, não), servidor SSH do laboratório, `git` em Linux/Windows Server (só Windows 11 com Git for Windows 2.54).

### Decisões de desenho

- **Opcional, desligado por padrão, por organização (DEC-037).** Uma organização tem até **quatro destinos**; cada um nasce `enabled = false` e a organização sem destino não exporta nada. A cópia canônica continua no PostgreSQL e no armazenamento de artefatos; o Git é cópia a jusante e **nunca** a substitui (DEC-044). Apagar um destino não apaga nada do repositório.
- **Binário `git` do sistema** (decisão do responsável), sem crate nova. Sem `git` no PATH a funcionalidade fica **indisponível e sinalizada** (`git_available: false` na listagem, destino em `git_unavailable`, aviso no `serve`); o backup canônico e a ingestão não dependem disso.
- **Só a representação sanitizada (P-31).** A rotina `git_export_claim` nomeia apenas `sanitized_artifact_id`/`sanitized_sha256`; o motor verifica o SHA-256 contra o que o banco guarda e **varre** o texto (`scan.rs`) antes de gravar: bloco `-----BEGIN ... PRIVATE KEY-----`, `usuario:senha@` em URL e palavra-chave de segredo (`password`, `secret`, `psk`, `token`, `community` com `snmp`, `encrypted-password`...) seguida de valor que **não** seja `<redacted>`/máscara — a ocorrência conta como redigida se um marcador de redação vier **antes da próxima palavra-chave da mesma linha** (o catálogo imprime qualificadores: `password irreversible-cipher <redacted>`, `snmp-agent community read cipher <redacted>`, `password manager user-name "x" plaintext <redacted>`; revisão A1) —, `chave=valor` (RouterOS), `key` de `tacacs`/`radius`/`isakmp`, `shared-key` e SNMPv3 `auth <alg> <frase> priv <alg> [bits] <frase>`. É **melhor esforço** sobre um vocabulário de palavras-chave: segredo sem palavra-chave conhecida passa e linha que só *parece* segredo é recusada (visível). A varredura é uma heurística de defesa em profundidade, não garantia (AGENTS.md): uma versão recusada fica `refused` com o código `secret_detected`, visível, auditada (`git_export.item_refused`, sem o texto) e **não** para as demais nem o destino.
- **Uma exportação por versão sanitizada.** Fila durável `git_export_items` (um item por destino e versão, na ordem em que o SERVER confirmou), enfileirada pelo próprio ciclo a partir de `config_versions.created_at >= export_since` (o início do destino; **o histórico anterior não é exportado**). Cada versão vira **um commit** quando o texto sanitizado muda; se for igual ao que o repositório já tem, o item fecha `unchanged` sem commit (ex.: só um segredo mudou).
- **Caminho determinístico feito só de identificadores:** `[base_dir/]<organização>/<site ou no-site>/<ativo>/configuration.txt`. O nome do ativo (texto livre) nunca entra; cada segmento passa por `safe_segment` (1 a 64 de `A-Za-z0-9._-`, sem começar por `.`, sem nome reservado do Windows). Um ativo que muda de site tem o arquivo **movido** (`git rm` do caminho antigo), não duplicado.
- **Commit determinístico:** autor e *committer* = identidade do destino; data = instante da confirmação central da versão (`created_at`, fuso `+0000`); mensagem `Configuration of asset <id>` + trailers `Tarantula-Organization/-Asset/-Version/-Sequence` (só identificadores, nunca texto de equipamento).
- **Idempotente após queda.** O clone de trabalho (`<TARANTULA_GIT_EXPORT_DIR>/<organização>/<destino>/repo`) é **cache descartável**: toda execução o coloca exatamente na ponta do remoto (`checkout -B` após `fetch`) e o refaz. Cada entrega de um item à execução conta uma tentativa **antes** de qualquer commit; um item com `attempts > 1` é procurado primeiro no remoto pelo trailer `Tarantula-Version: <id>` (`git log -F --grep`) **só no intervalo `<último commit contabilizado>..<ponta do remoto>`** (o ramo todo quando nunca exportou) e só vale se o blob em `<commit>:<caminho>` for **idêntico** ao `hash-object` do texto sanitizado da versão (o remoto não é confiável e uma mensagem de commit é texto de qualquer um): achado, é registrado `exported` com aquele commit e **não** se commita de novo (queda entre o push e o banco).
- **Divergência nunca é resolvida com força.** O status guarda o último commit que o SERVER empurrou (`last_exported_sha`). Se a ponta do remoto não o contém (histórico reescrito, ramo trocado ou apagado), o destino **para** em `diverged` (nenhum push, `git_export_due` não o oferece mais, auditoria `git_export.diverged`) até um administrador aceitar (`POST .../acknowledge-divergence`), quando a exportação continua **por cima** do que o remoto tem. Um push recusado por não ser *fast-forward* é corrida (`remote_moved`, nova tentativa com *backoff*; a próxima execução decide). Nenhum comando leva `--force`, `--force-with-lease` ou refspec com `+` no lado remoto; o `+` do `fetch` é do ramo de rastreamento **local**.
- **Falha do destino independente do backup e da coleta.** Qualquer falha (remoto fora, credencial, chave de host, divergência, `git` ausente, artefato ilegível) é código fixo no status do destino com *backoff* exponencial (30 s dobrando até 1 h, jitter de 50 a 100 %, `git_export_due`); a ingestão e o backup nunca esperam o Git. Suspender a organização só tira os destinos do agendador (DEC-067).
- **A versão fica segura até exportar (03-T16).** O enfileiramento segura a versão com `config_version_references` (`kind = git_export`, `ref_id = <destino>:<versão>`) e a execução a segura de novo; a referência é solta quando o item fecha (exportado, igual, recusado ou sumido), ao **desligar** o destino (para o destino parado não travar a retenção para sempre; ela volta ao rodar) e ao **apagar** o destino. Item pendente cuja versão sumiu fecha como `gone`; itens fechados de versão que a retenção já removeu saem da fila (`git_export_prune`).
- **Organizações isoladas.** Toda rotina exige o contexto de organização da transação (`PTA20`); o clone de trabalho é por organização **e** destino; o runtime só **lê** status e fila (RLS: administradores) e só escreve a configuração do destino (colunas, `revision` de um em um); estado, fila e auditoria do sistema só por rotinas `SECURITY DEFINER` com `search_path` fixo.

### Credencial, chave de host e processo `git`

- **Credencial = perfil de credencial (03-T9) feito para este uso (`purpose = git_export`, migração 0191), nunca copiada nem devolvida.** O perfil tem **uma finalidade, fixa na criação**: `asset` (padrão; ligado a ativos e entregue ao AGENT) ou `git_export` (só `ssh_key`, `https_token`, `https_basic`). Um perfil `asset` **não** serve a destino Git (`errors.credential_id = purpose_not_allowed` na API; gatilho do banco; `git_export_credential` só responde por perfil `git_export`, então um destino antigo ligado a perfil `asset` falha fechado com `credential_unavailable`) e um perfil `git_export` **não** se liga a ativo (`purpose_not_allowed` em `POST .../assets/{a}/credentials`; gatilho do banco). `ssh_key` **sem frase-senha** para `ssh://`; `https_token` (cabeçalho `Authorization: Bearer`) ou `https_basic` para `https://`. A rotina `git_export_credential` entrega o texto cifrado do perfil **ligado ao destino da organização do contexto**; o SERVER abre com `TARANTULA_CREDENTIAL_KEY` (AAD de 03-T9). Um perfil em uso por destino não pode ser excluído (`409 credential_in_use`, gatilho `credential_profiles_git_guard`). O segredo vai ao `git` por **arquivo/variável**, nunca por argumento: a chave SSH é um arquivo `0600` num diretório `0700` próprio da execução (`run-<aleatório>`), sobrescrito com zeros e apagado ao fim (também em erro); o cabeçalho HTTP vai em `GIT_CONFIG_COUNT/KEY_0/VALUE_0` **com escopo do host** (`http.https://host/.extraHeader`). `CallEnv` e `Auth` não imprimem valores (`Debug`) e os campos são `Zeroizing`.
- **Chave de host SSH fixada por administrador**, como as dos ativos: `ssh_host_key` (`tipo base64` de `known_hosts`, tipos de 03-T5, blob conferido contra o tipo) é obrigatória para `ssh://` e a API devolve a **impressão digital** `SHA256:`. A execução escreve um `known_hosts` só com essa chave (`[host]:porta` fora da 22), `StrictHostKeyChecking=yes`, `HostKeyAlgorithms` = o tipo fixado, `GlobalKnownHostsFile` vazio, `BatchMode`, `IdentitiesOnly`, `IdentityAgent=none`, sem senha/teclado interativo/`ProxyCommand`/multiplexação, `ServerAliveInterval`. Mudou a chave do servidor: `host_key_rejected`, nada é enviado. HTTPS usa a verificação de certificado do sistema (`http.sslVerify=true`; no Windows `http.sslBackend=schannel`, o repositório de certificados da máquina) e **não segue redirecionamentos** (`http.followRedirects=false`).
- **Argumentos fixos e valores validados (`remote.rs`).** URL por lista de permissão: `https://host[:porta]/caminho` (sem usuário/senha) e `ssh://usuario@host[:porta]/caminho` (usuário obrigatório); recusados `http://`, `git://`, `host:caminho`, `ext::`, `fd::`, host/usuário que começa por `-`, consulta, fragmento, espaços, controle e fora da lista de caracteres; `file://` só com `allow_file_protocol` (testes). Ramo e diretório-base por lista de permissão (sem `..`, `//`, começo `-`/`.`, `HEAD`, `.lock`). Todo valor de administrador vai **depois de `--`** ou dentro de um refspec que começa por `refs/`; autor e e-mail validados (sem `<`, `>`, controle) e passados por **ambiente**. O banco repete as regras mais perigosas em `CHECK`.
- **Processo (`process.rs`):** `std::process::Command`, **sem shell**; `env_clear()` e só `PATH`, as variáveis do sistema que o Windows exige, `HOME`/`TEMP` privados, `GIT_CONFIG_NOSYSTEM`, `GIT_CONFIG_GLOBAL` = arquivo vazio, `GIT_TERMINAL_PROMPT=0`, `GIT_ALLOW_PROTOCOL=ssh:https` (`+file` nos testes); em cada comando `-c core.hooksPath=<diretório vazio>` (os *hooks* do clone nunca rodam, nem `post-checkout`/`post-commit`), `credential.helper=`, `core.symlinks=false`, `core.fsmonitor=false`, `protocol.version=2`, `transfer/fetch/receive.fsckObjects`, `gc.auto=0`, `submodule.recurse=false`; `commit --no-verify --no-gpg-sign`. Prazo (120 s de rede, 30 s local) e teto de 1 MiB de saída por comando; no prazo estourado mata-se a **árvore** de processos (`taskkill /T` no Windows, grupo de processos no Unix), para não deixar `ssh` pendurado. Escrita de arquivo no clone recusa passar por *symlink* ou sobre algo que não é arquivo (o remoto não é confiável).
- **Lista de hosts da instalação: obrigatória, falha fechada (revisão A3; substitui a versão "opcional" de 0190).** `TARANTULA_GIT_EXPORT_ALLOWED_HOSTS` (nomes, `*.sufixo` ou IPv4 canônico, definida por quem opera o SERVER, não por organização). **Sem ela nenhum destino é alcançável**: criar é `errors.url = host_allowlist_required`, e executar/testar um destino que já exista falha com o mesmo código (visível no status e em `export_available: false`/`host_allowlist_configured: false` da listagem; nada mais para: a ingestão e o backup seguem, e as versões ficam seguradas). Com a lista: host fora dela é `host_not_allowed`; **literal de IP** (inclusive formas decimal, hexadecimal, curta e octal, que o `getaddrinfo` leria como IPv4) só passa se estiver listado **exatamente** e nunca por curinga; `localhost`, `*.localhost`, loopback, `0.0.0.0`, *link-local* (`169.254/16`, `fe80::/10`), multicast, endereços de metadados de nuvem (`169.254.169.254`, `100.100.100.200`, `192.0.0.192`, `metadata.google.internal`...) e **qualquer literal IPv6** são recusados **mesmo listados**, e uma lista que os nomeie impede o `serve` de subir (em vez de fingir que os admite). Modo de teste interno (`ExporterOptions::allow_any_host`, que o `serve` nunca liga) mantém o comportamento antigo para os testes falarem com `127.0.0.1`. **Limite conhecido:** a checagem é sobre o NOME; um nome listado que resolva para um endereço interno (DNS adulterado, *rebinding*) é alcançado — a lista só vale tanto quanto o DNS da máquina, por isso é do operador. `POST .../test` é limitado e não é oráculo de varredura (ver "Revisão do Sênior").

### Dados (migração 0190)

| Tabela | Conteúdo | Escrita |
|---|---|---|
| `git_destinations` | configuração (nome único sem caixa, `enabled`, `url`, `branch`, `base_dir`, autor, `credential_id`, chave de host e impressão digital, `export_since`, `revision`); no máximo 4 por organização | administradores (RLS), só as colunas da configuração; `revision` de um em um |
| `git_destination_status` | `state` (`idle`, `ok`, `retrying`, `diverged`, `git_unavailable`), falhas consecutivas, `next_attempt_at`, último código de erro, `last_exported_sha`, `diverged_at`, cursor do enfileiramento | só rotinas |
| `git_export_items` | fila: `pending`, `exported` (com commit), `unchanged`, `refused` (com código), `gone`; `attempts`; item finalizado é imutável (gatilho, também para o dono) | só rotinas |

Rotinas (todas `SECURITY DEFINER`, `search_path` fixo, `PTA20`): `git_export_due`, `git_export_state`, `git_export_enqueue`, `git_export_claim`, `git_export_mark`, `git_export_succeeded`, `git_export_failed`, `git_export_acknowledge` (exige administrador), `git_export_credential`, `git_export_prune`. Gatilhos: limite de 4 destinos (serializado), `revision` de um em um, status inicial, **reinício** do estado ao mudar `url`/`branch` (o commit empurrado ao remoto antigo nada diz do novo) e fim do *backoff* ao mudar credencial/chave/ligar, soltar as referências ao desligar/apagar, impedir apagar perfil de credencial em uso. Política de auditoria de sistema: `git_export.exported|failed|diverged|item_refused`.

### API (sob `/api/v1`; `401` antes de tudo, depois organização `404`, capacidade `403`, só então o corpo; Problem Details)

| Rota | Capacidade | Efeito |
|---|---|---|
| `GET`/`POST /organizations/{o}/git-destinations` | `GitExportRead` / `GitExportManage` | lista (com `git_available`) / cria **desligado** (`Idempotency-Key`; `409` nome repetido ou 5º destino) |
| `GET`/`PATCH`/`DELETE .../git-destinations/{d}` | read / manage | `ETag` = revisão; `PATCH` e `DELETE` com `If-Match` (`412`/`428`); `PATCH` valida o resultado inteiro, liga/desliga, troca URL/credencial/chave |
| `POST .../{d}/test` | manage | `ls-remote` do ramo: `ok`, código fixo, `branch_exists`; não muda o status |
| `POST .../{d}/run` | manage | executa agora; `409 git_export_run_in_progress`, `409 git_destination_disabled`; falha do destino é `200` com `result: failed` |
| `POST .../{d}/acknowledge-divergence` | manage | aceita o remoto como está (`409 not_diverged` se não parou) |
| `GET .../{d}/exports?cursor&limit&state` | read | histórico da fila, mais novo primeiro (cursor = sequência) |

Capacidades novas: `git_export.read` e `git_export.manage`, **somente administrador da organização e administrador global** (acesso global sem vínculo auditado: `git_destination.listed|read|exports_listed`); nunca concedíveis a operador; `Capability::ALL` = 35 (as contagens, a matriz T-04 e `GET /roles` foram atualizados). Auditoria do usuário: `git_destination.created|updated|deleted|tested|run_requested|divergence_acknowledged` (ids, revisão e `enabled`; **nunca** URL com segredo, credencial ou texto de configuração).

Variáveis: `TARANTULA_GIT_EXPORT_DIR` (padrão `data/git-export`; sem aspas, `$`, crase, **espaço** nem controle no caminho, porque `GIT_SSH_COMMAND` passa por um shell; **criado `0700` se não existir e recusado se aberto**: modo 0700 no Unix, ACL sem Everyone/Users/Authenticated Users com leitura ou escrita no Windows), `TARANTULA_GIT_EXPORT_INTERVAL_SECONDS` (10 a 86 400, padrão 60; presente e inválida impede o serviço), `TARANTULA_GIT_EXPORT_ALLOWED_HOSTS` (acima; **sem ela nada é alcançável**). O agendador sobe com o `serve` quando há armazenamento de artefatos; destinos `https`/`ssh` precisam de `TARANTULA_CREDENTIAL_KEY` (sem ela: `credential_key_missing`, visível).

### Decisões de segurança para a revisão do Sênior

1. **Só o sanitizado sai**, por construção (a rotina de reivindicação não conhece as outras colunas) **e** por varredura; a varredura recusa a versão, nunca a mascara.
2. **Nenhum segredo em argumento, URL, log, auditoria, status, fila ou resposta**; arquivo `0600` apagado, variável de ambiente do filho, `Zeroizing`; varredura do teste em todas as tabelas (menos `credential_secrets`) e nas respostas.
3. **Nenhuma exceção a "sem força"**: argumentos construídos por funções puras testadas; a divergência é detectada **antes** de qualquer commit.
4. **Valores de administrador são dado**: lista de permissão, `--`, refspec com `refs/`, ambiente para identidade; o banco repete.
5. **O remoto não é confiável**: *hooks* desligados, *symlinks* desligados e recusados na escrita, `fsck` nos objetos, protocolos restritos, sem redirecionamento, sem submódulos, clone refeito a cada execução.
6. **Chave de host fixada** (nada de "aceitar o primeiro"); mudança de chave = falha sem envio de credencial.
7. **Isolamento entre organizações e destinos**: `PTA20` em toda rotina, clone separado, fila por destino, RLS administradores, runtime sem escrita em estado/fila.
8. **Falha fechada e visível**: código fixo, *backoff*, auditoria na mudança de situação (não a cada tentativa), `git` ausente sinalizado.
9. **Risco residual (mesmo modelo de confiança de 03-T2/T16):** um runtime comprometido pode chamar as rotinas e marcar itens como exportados, ou ler o texto cifrado do perfil de um destino da organização do contexto (sem a `TARANTULA_CREDENTIAL_KEY` não o abre); e o SERVER faz conexões em nome de administradores de organização (SSRF): mitigado pela lista de hosts **obrigatória** (acima; ainda depende do DNS) e pelos limites do teste de conexão.

### Provas

(Contagens abaixo anteriores à revisão; as atuais estão em "Revisão do Sênior".) `cargo test -p tarantula-server --lib git_export` (21 testes sem banco: URL/ramo/diretório/caminho hostis, chave de host, varredura, *backoff*, argumentos sem força, comando SSH, escrita sem atravessar *symlink*, ambiente/arquivo do segredo apagado, `git` ausente, saída/prazo do processo) e `--test git_export` (**27 testes**, PostgreSQL descartável + `git` real + remotos bare locais): um commit por versão com autor/data/mensagem determinísticos, só sanitizado, caminho de identificadores e arquivo movido ao mudar de site; texto sanitizado igual = sem segundo commit; destino desligado intocado; queda entre push e banco sem commit duplicado (`Fault::CrashAfterPush`); remoto fora (código, *backoff* crescente, fora de `due`, ingestão central intacta, recuperação, auditoria sem repetição); versão aguardando exportação sobrevive à retenção e sai dela depois; histórico reescrito/ramo apagado → `diverged` sem tocar o remoto, reconhecimento e continuação por cima; mudar a URL esquece o remoto antigo; texto com segredo recusado e as demais versões seguem; nome de ativo hostil sem efeito no caminho; duas organizações e três destinos sem mistura (clones separados; `PTA20` em todas as rotinas); `git` ausente visível; URL/ramo/diretório hostis (API e `CHECK`); lista de hosts; credencial pelo cofre sem aparecer em lugar nenhum e perfil em uso não excluível; papéis (operador/leitor `403`, outra organização `404`, `401`); CRUD com `If-Match`/idempotência/auditoria; desligar solta as referências e o limite de quatro; *hooks* plantados nunca rodam; *symlink* no remoto não escreve fora; artefato ilegível = nova tentativa, não recusa; uma execução por destino; teste de conexão sem efeito; histórico paginado e agendador que para; privilégios do runtime e RLS. Também `--test authorization_matrix` (+3 endpoints), `authorization`, `roles`, `contract`, `migrations_checksums`, `audit_read`, `retention`, `credential_profiles`, `config_ingest`, `assets_lifecycle`, `rls` e o lint `tools/openapi_lint.py` (0 violações).

**Mutações** (uma proteção quebrada por vez, a suíte rodada, o defeito desfeito), todas mortas: `--force` e refspec `+` no push; verificação de divergência; varredura de segredo; `core.hooksPath`; busca do trailer após queda; destino desligado executado; `file://` aceito fora de teste; host/usuário/ramo/segmento que começa por `-`/`.` e `..` em caminho de URL; clone sem organização no caminho; remoção do arquivo antigo; último commit esquecido; GitExportManage sem administrador; sanitizado trocado por normalizado (rotina de reivindicação); referência não solta ao fechar o item; retenção sem a referência (enfileirar e reivindicar juntos); falha sem *backoff*; destino divergido ainda oferecido; recusa sem auditoria; perfil em uso excluível; limite de quatro; `UPDATE` do runtime em `export_since`/`created_at`/`created_by`, no status e na fila; leitura da fila por qualquer membro; desligar/apagar sem soltar referências; mudar a URL sem reiniciar o estado. **Sobrevivem** (camadas redundantes por desenho): a referência só do enfileiramento (a reivindicação a refaz, e o clone é refeito de qualquer modo); `git_export_mark` sem validar o desfecho (o `CHECK` da tabela cobre).

### Limites conhecidos e dívidas

- **Não provado:** SSH e HTTPS reais (autenticação, chave de host, `Bearer` aceito pelo servidor); servidor SSH do laboratório; Linux e Windows Server; `git` abaixo de 2.31 (usa `GIT_CONFIG_COUNT`). `https_token` vai como `Bearer`; provedores que exigem Basic usam `https_basic`.
- A chave SSH com frase-senha não é suportada (`credential_unsupported`). No Windows o diretório de trabalho herda a ACL da raiz, que o `serve` agora **confere** (recusa subir se Everyone/Users/Authenticated Users leem ou escrevem; o OpenSSH também recusa chave com ACL aberta). Cópias do segredo no corpo bruto/serde não são zeradas (melhor esforço, como em 03-T9).
- O histórico anterior à criação do destino não é exportado; mudar `url` ou `branch` não reexporta o que já saiu; a ordem de commits é a de **confirmação**, então uma versão tardia (observada antes, confirmada depois) deixa o *HEAD* com o texto dela mesmo que a versão atual do ativo seja outra (o trailer diz qual é).
- A varredura é heurística (falsos positivos recusam uma versão, visível; segredo sem palavra-chave passa). Redação de modelo continua sendo a barreira principal.
- O clone cresce com o repositório remoto (sem `gc`, sem `--depth`: a verificação de divergência precisa do histórico); um repositório enorme só é limitado pelo prazo de 120 s. O ciclo do agendador é sequencial (um destino lento atrasa os demais); 100 destinos por ciclo.
- Janela de 10 minutos na varredura de enfileiramento (transação de ingestão mais longa que isso pode ser perdida); só a retenção mínima de um dia protege a versão entre a confirmação e o enfileiramento.
- `Fault::CrashAfterPush` é injeção de falha pública no `ExporterOptions` (usada só em teste; `serve` nunca a define). Nenhum painel/WEB nesta tarefa.

## Agendas generalizadas (03-T14)

Agendas de **status, configuração e fatos**, por ativo ou por filtro (site, etiqueta, modelo), com cron + fuso IANA ou intervalo fixo, executáveis pelo AGENT **sem o SERVER**. Código: `crates/contracts/src/schedule.rs` (motor único, usado pelo SERVER e pelo AGENT), `Tarantula-SERVER/src/schedules.rs` + `schedules_api.rs`, migração `0180_schedules.sql`, `Tarantula-AGENT/src/schedule.rs` + `jobs.rs` (adoção, aquecimento de credenciais, execução) e a migração do AGENT `0014_schedule_occurrences.sql`. Sem interface WEB e sem notificações (fora do escopo desta trilha).

### Decisões do Gerente aplicadas

1. A agenda é criada e mantida por **Administrador da organização**. A autorização para executar é **ato desse administrador**, com validade explícita (`valid_for_seconds`, de 3 600 s a 31 536 000 s) limitada por um **teto da organização** (`schedule_policy`, padrão 90 dias) e **renovada por ele** (renovar é uma nova revisão, que escreve `authorized_by/at/until` de novo; retomar também exige autorização vigente ou nova).
2. A agenda **nunca herda concessão de operador**: nenhuma concessão (`CollectionRun` etc.) entra no caminho; o job nasce em nome de quem autorizou (`collection_requests.requested_by = authorized_by`). Até o "executar agora" (`run`) é ato do administrador (`ScheduleManage`), e não uma coleta de operador.
3. **Escrita não é agendável.** Só `config` (fluxo com capacidade `config.collect`) e `facts` (`facts.collect`); a API recusa fluxo de outra capacidade na criação. `status` segue nas agendas de status existentes (ver o desvio nas dívidas).
4. A rotina de ingestão da 03-T12 (`ingest_config_collection_core`, renomeada pela 0171) **não foi substituída**; fatos têm rotina própria (`ingest_facts_collection`).

### Modelo de dados do SERVER (0180)

- `schedule_policy` (teto de autorização por organização, revisão e `updated_by`), `schedules` (identidade e `kind`), `schedule_revisions` (histórico imutável: cada mudança é a **próxima** revisão), `schedule_executions` (histórico de execuções; sem FK para ativos, para sobreviver à exclusão do ativo; congelado por gatilho). Tudo com `RLS FORCE`; o runtime só lê e insere (nunca `UPDATE`/`DELETE`).
- `schedule_revisions_guard` (BEFORE INSERT/UPDATE/DELETE, serializado por trava consultiva por agenda, porque o runtime não tem `UPDATE` em `schedules`): a revisão é exatamente a próxima (sem regressão, sem lacuna); **agenda removida é final** (lápide); a fase do intervalo é mantida enquanto o intervalo é o mesmo; `changed_by` é o usuário atuante; o modelo precisa estar publicado; a autorização ou é **herdada sem alteração** ou é **dada agora** pelo usuário atuante, no futuro e dentro do teto da organização.
- View `schedule_catalog` (`security_invoker`): revisão mais recente de cada agenda mais as agendas de status antigas (`agent_status_schedules`, somente leitura, marcadas `legacy`).
- Funções (todas com `search_path` fixo): `schedule_zone_offset`, `schedule_zone_known`, `schedule_zone_rules(zona, de, até)` (transições a partir do tzdb do PostgreSQL), `schedule_target_assets` (alvo de uma revisão), `collection_schedule_entries` (interna, sem `EXECUTE` para o runtime), `collection_schedule_snapshot` (o que o pacote carrega), `claim_scheduled_occurrence` (adoção), `ingest_facts_collection`, `record_schedule_claim_refused`.
- **Eleição do AGENT executor**: para cada ativo, o AGENT de **menor `agent_instance_id`** entre os que têm agenda de status **ativa e vigente** nele. Dois AGENTs não coletam o mesmo slot, salvo particionados; nesse caso o SERVER adota a primeira adoção (índice único de uma coleta aberta por ativo; a segunda recebe `busy`/`stale`).

### Motor de agendas e identidade da ocorrência (`tarantula_contracts::schedule`)

- **Cron** de 5 campos (lista, faixa, passo; 0 e 7 = domingo; dia do mês e dia da semana seguem a regra tradicional: os dois restritos casam por OU; se um deles começa por `*`, os dois precisam casar). Expressão que **nunca dispara** (ex.: 31 de fevereiro) é recusada na criação (varredura de um ciclo de 28 anos). **Intervalo** de 60 s a 366 dias com âncora (a fase é mantida entre revisões; slots em UTC).
- **Fuso e horário de verão** (regra única, testada nos dois lados): o slot cron é um horário local do fuso da agenda, resolvido para um instante UTC por `ZoneRules` (offset inicial + transições + janela de validade).
  - **Sobreposição** (o relógio volta; o horário local ocorre duas vezes): roda **uma vez, na primeira ocorrência** (instante mais cedo). Um cron de hora em hora não repete a hora duplicada; um intervalo fixo não é afetado (é UTC).
  - **Lacuna** (o relógio avança; o horário local não existe): roda **uma vez, no instante que o offset ANTERIOR à transição dá** (o slot é empurrado para depois da lacuna); nenhum minuto da lacuna se perde, e o slot da lacuna e o horário real que cai no mesmo instante são **um** slot só.
  - O AGENT **não tem tzdb**. O SERVER deriva as transições do tzdb do PostgreSQL (bisseção por dia, no máximo 128 transições por fuso, janela UTC de dia−3 d a dia+48 d, quantizada por dia) e as entrega no pacote assinado. Sem regra de fuso para um slot, **nada é adivinhado**: a entrada ativa é recusada (AGENT) ou o cursor não anda e recalcula depois.
- **Identidade**: `occurrence_id(organização, ativo, agenda, revisão, slot UTC)` = SHA-256 truncado em 16 bytes (32 hexadecimais) sobre o rótulo `tarantula/schedule-occurrence/v1` e campos com prefixo de tamanho. Vetor fixado em teste: `("o","a","s",1,0) -> 14ac90896aac073c6227b6d455ba6c73`. O id é o **`job_id`** da ocorrência nos dois lados; o SERVER recalcula e recusa qualquer id que não seja esse (`not_a_slot`).
- **Catch-up (coalescência)**: se vários slots venceram (AGENT parado, relógio não provado, SERVER ausente), roda **uma** execução, no **último** slot vencido, e registra `absorbed` = quantos slots foram absorvidos (histórico e auditoria). Janelas: `starts_at` (nada antes), `ends_at` (nada em/depois, nem como catch-up de slot que estava dentro) e fim da autorização (`authorized_until`: vencida, a revisão não roda mais).

### API administrativa (OpenAPI, lint 0: 79 caminhos, 120 operações)

Sob `/organizations/{o}/`: `GET|POST schedules`; `GET|PUT|DELETE schedules/{s}` (PUT substitui = nova revisão; DELETE = lápide; ambos exigem `If-Match`); `POST schedules/{s}/pause`, `.../resume` (corpo opcional `valid_for_seconds`) e `.../run` (executar agora); `GET schedules/{s}/executions` (histórico com cursor opaco); `GET|PUT schedule-policy` (teto, com `If-Match`). Mutações exigem `Idempotency-Key` (mesma chave com outro corpo = 409), erros são RFC 9457, o ETag é o número da revisão, `401` vem antes de qualquer outra coisa e a paginação é por cursor (padrão 50, máximo 100). `run` cria `collection_requests` + `jobs` por `dispatch::accept_collection_job` (origem `manual` em `schedule_executions`, janela de 24 h). Auditoria: `schedule.created|updated|paused|resumed|removed|run_requested|listed|read|executions_listed`, `schedule_policy.updated` e, do banco, `schedule.occurrence_claimed|occurrence_refused`.

### Autorização (T-04)

Novas capacidades `ScheduleRead` (todos os membros) e `ScheduleManage` (Administrador da organização; o Administrador global é admitido como nas demais capacidades administrativas). Operador e Leitor **não** gerenciam (`403`, e o RLS repete a regra no banco). Total de capacidades: 35; matriz (`tests/authorization_matrix.rs`), `GET /roles` e rótulos atualizados.

### Pacote de operação (02-T13) e protocolo

- `OperationPackageBody` ganha `collection_schedules` (20), `schedule_models` (21) e `schedule_zones` (22); o hash do conteúdo inclui o retrato das agendas **só quando não vazio** (pacote sem agendas mantém o hash antigo). Entradas: a última revisão de cada agenda da organização que tenha ao menos um ativo do AGENT; pausada e removida vão **sem ativos e sem modelo** (só para a trava de revisão e a lápide; a removida fica 60 dias). Organização suspensa: documento **vazio** (o AGENT cancela o que tinha).
- Tetos novos (`contracts::operation_package`): **corpo de 5 MiB** (era 1 MiB: o modelo viaja dentro), mensagem de 6 MiB, 300 agendas, 6 000 referências de ativo, 16 modelos de até 768 KiB e 16 fusos. O teste de teto foi estendido para o corpo máximo.
- Quadro novo `AgentFrame.schedule_claim = 40` (`ScheduleOccurrenceClaim`: ocorrência, agenda, revisão, ativo, slot, `absorbed`); a resposta é o `JobReply` com o token. `JobAssignment.kind = 13` (`config.collect` ou `facts.collect`). Fatos voltam como carga `TARANTULA_AGENT_FACTS_V1\n` + JSON (no máximo 64 fatos, 16 KiB cada, 40 KiB no total); relatório de configuração em job de fatos (e o inverso) é recusado.

### Comportamento do AGENT (migração 0014)

- `schedule_cursors` (um por agenda/revisão/ativo: `covered_until_unix`, `next_slot_unix`), `schedule_floor` (maior revisão vista e `removed`), `schedule_occurrences`, `schedule_state`; `agent_jobs` ganha `kind, origin, adopted, schedule_id/revision, scheduled_at_unix, absorbed`.
- **Revisão só avança**: revisão menor que a vista no piso é recusada e contada; agenda removida é final no AGENT (uma ativa com o mesmo id depois da lápide é recusada). Cada entrada é validada sozinha: uma ruim é descartada e as outras seguem.
- `tick(store, TrustedTime)` (a cada ciclo; barato quando nada venceu): exige **pacote vigente e tempo comprovado** (`package::gate`; DEC-026/036). Pacote vencido, relógio não provado ou política `organization` com item vencido: **nada roda e nenhum cursor anda** (volta quando houver prova, e o catch-up absorve). Materializa **uma** ocorrência por cursor (`INSERT OR IGNORE` pelo id determinístico), anda o cursor e só então inicia o job, que é um job comum do AGENT (`origin=schedule`, `adopted=0`, token provisório).
- **Offline**: a ocorrência executa sem sessão com o SERVER, com o modelo e o endereço do pacote assinado e a credencial **já no cofre**. Para isso, a cada sessão `warm_credentials` busca (até 64) as credenciais dos ativos das agendas ativas que faltam ou estão mais antigas que a referência do pacote; o SERVER continua decidindo se cópia local é permitida (DEC-021). Credencial ou autorização vencida (DEC-026) impede a execução. Sem cópia local, o job falha **de forma visível** (`credential_unavailable`), nunca com credencial vencida.
- **Adoção na próxima sessão** (antes de `flush`): o AGENT envia `schedule_claim`; o SERVER adota a ocorrência como job `running` do AGENT com token 1 (idempotente: o mesmo AGENT repetindo recebe o mesmo token) e o job fecha como qualquer outro (tickets, artefatos, relatório, versão ou fatos). A resposta `stale` descarta a cópia local (o resultado fica preservado no relatório de falha); `busy`/`unavailable` tentam depois. Jobs não adotados são ignorados por `flush` e `renew`.

### Decisões de segurança para a revisão do Sênior (revisão obrigatória)

1. **Cada adoção é validada de ponta a ponta no SERVER, sem confiar no relógio nem na palavra do AGENT**: id recalculado (`not_a_slot`); revisão existente e `active`; slot depois da criação da revisão, antes do fim da autorização e da janela, **no máximo 300 s no futuro**; ativo no alvo da revisão e **servido por este AGENT** (agenda de status ativa); e o slot **pertence à cadência** da revisão (`slot_is_valid`, o mesmo motor do AGENT, antes do `COMMIT`; senão a adoção é desfeita e auditada). Falha fechada: na dúvida, `stale`.
2. **A autorização é do administrador e não vaza**: o job de uma ocorrência é criado em nome de `authorized_by`; o `authorized_until` do job é só a janela de **relato** (1 h), e a autorização real está no payload e na revisão; ninguém (nem o AGENT) estende a validade.
3. Nenhuma credencial de operador, concessão ou sessão é usada pela agenda; `schedule_executions`, `jobs`, saída e auditoria nunca guardam a senha (teste de vazamento nas linhas relevantes).
4. A trilha de revisões é **imutável** (gatilho; sem `UPDATE` para o runtime); a lápide é final; o teto de validade é verificado **no banco** (nem o dono passa).
5. Isolamento entre organizações: RLS FORCE em todas as tabelas, funções `SECURITY DEFINER` com `search_path` fixo e checagem do contexto da organização (`PTA20`); um AGENT só recebe agendas das organizações a que está vinculado.
6. Conteúdo de equipamento é dado: fatos passam pelas validações de nome e valor da 03-T12 e viram texto, nunca instrução.

### Provas (executadas)

- `cargo test -p tarantula-contracts --offline`: 25 + 6 ok (18 dos 25 são do motor: DST de primavera e outono em Nova York, Berlim e Lord Howe (meia hora), cron inválido, nunca dispara, vetor de identidade, coalescência, janelas).
- SERVER (`--test-threads=1`, PostgreSQL descartável em loopback): lib 194, `schedules` 9, `schedules_flow` 20, `authorization_matrix` 3, `authorization` 14, `roles` 4, `dispatch` 23, `jobs` 16, `collections_api` 21, `operation_package` 12, `migrations_checksums` 8, `audit_read` 16 e `contract` 6, todos ok.
- AGENT: lib 190, `jobs_e2e` 17, `package` 18, `package_e2e` 9 e **`schedule_e2e` 5**, todos ok. O E2E usa SERVER real (gRPC mTLS, pacote assinado, canal de artefatos) e AGENT real, e **derruba o SERVER antes do slot**: o AGENT reiniciado com relógio +240 s executa **uma** coleta (`absorbed >= 3`, id igual ao calculado pelo motor), não repete no mesmo ciclo nem após o reinício e, quando o SERVER volta, ele **adota** e fecha (versão de configuração, `schedule_executions`, sem nova conexão ao equipamento). Cobre ainda: fatos (`firmware = 9.9.1`, nenhuma versão de configuração); pausa, retomada e lápide pelo centro, com **controle positivo** (a retomada executa); pacote vencido (+46 d) e tempo não comprovado não executam; e o slot do dia de mudança de horário é o da regra (no dia do teste, `America/New_York`, outono: primeira ocorrência).
- OpenAPI lint com 0 violações; `cargo fmt --all -- --check` e `cargo clippy -p tarantula-contracts -p tarantula-server -p tarantula-agent --all-targets --offline -- -D warnings` limpos.

**Mutações** (uma proteção quebrada por vez, os testes da área rodados, o defeito desfeito e o arquivo conferido por hash; as de SQL por `CREATE OR REPLACE` no banco descartável, restauradas ao final). Mortas: validade do slot na cadência (Rust); id da ocorrência não conferido; autorização vencida no `claim` (SQL); ativo fora do alvo; AGENT que não serve o ativo; slot anterior à revisão; slot no futuro; **teto de autorização do banco** (sobreviveu à primeira rodada, porque o teste só passava pelo bloqueio do runtime; foi reescrito com o dono e um controle positivo, e então morta); lápide final (SQL); piso de revisão regressiva e lápide final (AGENT); autorização vencida no AGENT; pacote vencido e tempo não provado (`package::gate`); id com revisão diferente; sobreposição escolhendo o instante tardio; lacuna usando o offset de depois; eleição do AGENT; `ScheduleManage` dada ao operador (matriz); relatório de configuração aceito em job de fatos.

**Sobreviventes, por redundância deliberada** (a mesma proteção existe em outra camada): `slot < authorized_until` em `next_after` (o `judge` do `evaluate` já barra); limpeza de cursores de agenda que saiu do pacote (só as definições do pacote são avaliadas); `if !job.adopted` em `flush` (a adoção vem antes no mesmo ciclo); `schedule_org <> NEW.organization_id` no gatilho (a FK composta `(organization_id, schedule_id)` cobre). A pausa tem várias camadas independentes (o SERVER não envia ativos nem modelo da agenda pausada; o AGENT descarta ativos de entrada não ativa, filtra no `tick`, no `synchronize` e no `resolve`): cada uma, sozinha, sobrevive à mutação, e mesmo desligando as quatro do AGENT e fazendo o SERVER enviar os ativos o teste da pausa continua passando (hipótese, não verificada: o modelo da entrega pausada não vai no pacote e a ocorrência não chega a iniciar). Não há prova de que cada camada, isolada, seja necessária, nem de que a pausa seja testada contra uma regressão isolada de uma só camada.

### Limites e dívidas

- **Desvio**: o tipo `status` aparece só **na leitura** (`schedule_catalog`, via `agent_status_schedules`); criar ou alterar agenda de status continua nas rotas de status existentes (0021). Unificar a escrita é decisão futura.
- O teto do corpo do pacote subiu de 1 MiB para **5 MiB** (mensagem 6 MiB) porque o modelo viaja no pacote; rever se crescer o número de modelos distintos. Dependência: **`ring`** passou a ser usada por `crates/contracts` (SHA-256 da identidade); já estava no `Cargo.lock` e nenhuma crate nova entrou.
- A tolerância de 300 s para slot no futuro na adoção é provisória (relógio do AGENT contra o do SERVER). Não há **jitter**: milhares de ativos com o mesmo cron disparam juntos (a capacidade do AGENT é de 4 jobs simultâneos; o resto fica `due` e inicia nos ciclos seguintes; não medido).
- A eleição por menor `agent_instance_id` não balanceia carga e depende de a agenda de status do ativo estar ativa; a capacidade própria ativo↔AGENT (B8) segue pendente.
- A execução manual (`run`) usa janela de 24 h e cria um job por ativo do alvo; filtros muito grandes não foram medidos.
- O dia de **lacuna** (primavera) não foi exercido de ponta a ponta no E2E (não há mudança de relógio na janela do dia da execução); a regra é provada pelos testes do motor (Nova York, Berlim, Lord Howe), e a do outono também pelo E2E. O teste de E2E depende de uma zona em transição nos próximos 40 dias e se desfaz com aviso quando não há.
- As credenciais da agenda dependem do cofre local (DEC-021); sem cópia local a agenda só falha de forma visível offline. Renovar uma autorização vencida (nova revisão) é manual do administrador.
- Fora desta entrega: WEB, notificações, a suíte inteira do workspace e a medição de capacidade.

### Revisão do Sênior (Onda 6, migração 0191)

Correções da revisão de 03-T17 (a 0190 é imutável; tudo abaixo está na 0191 e no código). Cada comportamento de segurança foi provado por **mutação** (código quebrado, a suíte rodada, o código restaurado).

| Item | Decisão e prova |
|---|---|
| **A1** varredura × catálogo | Ocorrência de palavra-chave é redigida se um marcador vier antes da próxima palavra-chave da linha. Teste que aplica a sanitização de **cada** modelo do catálogo às fixtures de configuração do laboratório e exige `scan() == None`, e a mesma fixture sem as regras de redação (segredo literal) exige `Some` linha a linha (`tests/git_export.rs::catalog_scan`). Falsos negativos baratos cobertos: `chave=valor`, `tacacs`/`radius`/`isakmp key`, `shared-key`, SNMPv3 `auth`/`priv`; o teste que enganava (`crypto isakmp key`, que só falhava pela linha seguinte) foi separado. Heurística de **melhor esforço**, documentada em `scan.rs`. Mutação: marcador só no token seguinte (regra antiga) mata o teste do catálogo e o dos qualificadores. |
| **A2** finalidade do perfil | Coluna `credential_profiles.purpose` (`asset` padrão / `git_export`, `CHECK`, RLS inalterada); imutável (runtime sem `UPDATE` na coluna e gatilho que vale para o dono); no OpenAPI de criação e de resposta, na listagem/leitura e na auditoria `credential.created` (palavra fixa, `audit_read` a mostra). Destino Git só aceita `git_export` (API `check()`, gatilho `git_destinations_purpose_guard`, `git_export_credential`); perfil `git_export` não se liga a ativo (rota e gatilho). Camadas redundantes: a mutação só da API do vínculo sobrevive (o gatilho responde igual); a combinada (API + gatilho) é morta. **A WEB (`Pages/Credentials`, outra trilha) precisa expor `purpose` no formulário e filtrar/rotular os perfis `git_export` na tela de vínculo ao ativo; não foi tocada.** |
| **A3** SSRF | Fechado por padrão (ver "Lista de hosts"). `POST .../test`: um `Semaphore` global de trabalhos Git, **um teste por vez por destino**, no máximo `tests_per_minute` (6) por organização (`429 git_export_test_rate_limited`; `503 git_export_busy`), e **todas as falhas que dependem de como o remoto respondeu** (recusado, fechado, silêncio/`timeout`, banner, chave, credencial) viram `remote_unreachable`; códigos que são fatos do SERVER (`git_unavailable`, `host_*`, `url_not_allowed`, `credential_*`) ficam específicos. **Resíduo:** `run` e o status do destino ainda registram o código específico (`timeout`, `authentication_failed`...), mas só depois de um destino já listado, com versão pendente e *backoff*. DNS *rebinding*: documentado acima. A prova do *try_lock* por destino é só por leitura de código (um teste exigiria segurar um `git` lento). |
| **M1** | `run` e `test` rodam em `tokio::spawn` e o handler espera o `JoinHandle`: cancelar a requisição não solta a trava do destino (a transação com o `pg_try_advisory_xact_lock` vive na tarefa) enquanto o `git` trabalha. Teste com armazenamento lento: a requisição é cortada, a segunda execução recebe `Busy` e a primeira conclui o push. |
| **M2** | `Dirs::prepare` apaga (sobrescrevendo com zeros) `run-*` mais velhos que 3× o prazo de rede. |
| **M3** | `GitExporter::new` cria o diretório `0700` e **recusa** (não corrige) um existente aberto: modo no Unix; no Windows, `acl_allows_broad_access` (a mesma leitura da ACL de `artifact_store.rs`, estendida a leitura, com teste que concede leitura a Everyone via `icacls`). Espaço no caminho também é recusado (B2). |
| **M4** | Semáforo de `max_concurrent_jobs` (4) tomado **antes** de qualquer conexão (a trava do destino prende uma conexão durante a execução: o pool precisa ser maior que o semáforo); execução sem vaga devolve `Overloaded` (`503 git_export_busy`) sem reivindicar nem registrar nada. |
| **M5** | `max_workdir_bytes` (512 MiB, código fixo `workdir_too_large`) conferido após o `fetch`; o clone grande é apagado. |
| **M6** | `GIT_CEILING_DIRECTORIES=<raiz de trabalho>`; teste com a raiz dentro de uma árvore Git cujo `.git/config` reescreve a URL (`url.<x>.insteadOf`): a execução fala com o remoto verdadeiro. |
| **M7** | Busca do trailer restrita a `<último>..<ponta>` e blob igual ao `hash-object` do sanitizado; dois testes (conteúdo forjado; trailer e conteúdo corretos em histórico já contabilizado), cada um morto pela sua mutação. |
| **B1** | `ssh -F <ssh_config vazio da execução>`. **B4** | `status.stalled` (ligado, segurando versões, `retrying`/`diverged`/`git_unavailable` há ≥ 1 h) na API; `PATCH` que muda `base_dir` responde `warnings: [base_dir_changed_previous_files_remain]` e audita `base_dir_changed` (não apaga nada do repositório). **B5** | o agendador olha o desligamento entre destinos. **B6** | testes perguntam ao próprio `git` (`config --get`, `--get-urlmatch http.extraHeader`, protocolos) pela mesma `Runner`. |

**Provas desta revisão:** `cargo test -p tarantula-server --lib git_export` (28 testes), `--test git_export` (41), `--test credential_profiles` (21), mais `authorization_matrix` (fixture do destino passou a usar perfil `git_export`), `authorization`, `roles`, `contract`, `migrations_checksums`, `audit_read`, `rls`, `retention`; `tools/openapi_lint.py` 0 violações. **Mutações mortas:** A1 (regra antiga do marcador), A2 (API do destino; API+gatilho do vínculo), A3 (lista ausente = aberto; máquina/metadados/formas numéricas; curinga em literal de IP; colapso dos códigos do teste; limite por minuto), M1, M2, M4, M5, M6, M7 (blob; intervalo), B5. **Não provado:** SSH e HTTPS reais; Linux (os testes de modo `0700` e de `kill` por grupo compilam mas não rodaram); o *try_lock* por destino do teste; a regra de curinga `*.sufixo` contra DNS real.
