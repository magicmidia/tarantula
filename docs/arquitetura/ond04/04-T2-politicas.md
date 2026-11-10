> Parte do [CONTRATO-OND-04](../CONTRATO-OND-04.md) (índice, matriz de permissões, regras transversais e perguntas abertas). Um arquivo por tarefa: trilhas paralelas editam arquivos diferentes. **Rascunho (04-T1), corrigido após a revisão do Sênior.**

## Domínio de políticas (04-T2)

Fontes: DEC-016/017/019/129 (P-40), [ARQUITETURA](../ARQUITETURA.md) "DeviceModel e Policy" e "Conformidade…", roadmap 3.4, 03-T3 (modelos, `Param::accepts`, `pattern::compile`), 03-T15 (diff). Código novo: `Tarantula-SERVER/src/policies.rs` (+ `policies_api.rs` se passar de ~1 500 linhas), migração `0200_policies.sql`, `tests/policies.rs`. Dono dos arquivos compartilhados: Integrador.

### Princípios

- **A política descreve o que avaliar; não transporta comando.** A correção é uma **referência** a uma ação publicada do modelo (`remediation.action` + parâmetros literais); o comando é renderizado do modelo (T5), nunca vem da política.
- **Revisão publicada é imutável.** Mudar é publicar a revisão seguinte; restaurar uma versão antiga é criar um rascunho a partir dela e publicá-lo (a antiga não é tocada).
- Sem linguagem de programação: só os tipos de regra abaixo, regex de tempo linear e tetos fixos. Conteúdo de equipamento nunca vira regra sem passar pela importação (T4), que só produz **candidatos**.

### Documento `tarantula.policy/v1`

Todas as estruturas recusam chave desconhecida; versão de esquema diferente: `unsupported_schema` antes de qualquer outra leitura (mesma disciplina do modelo). Limites: documento ≤ 256 KiB, aninhamento ≤ 8, ≤ 200 regras, regex ≤ 512 bytes de fonte e compiladas por `device_model::pattern::compile` (o mesmo código e tetos do AGENT; fonte única de "regex abusiva"), ≤ 128 regex por revisão.

| Campo | Obrig. | Conteúdo |
|---|---|---|
| `schema` | sim | exatamente `tarantula.policy/v1` |
| `name` | sim | 1–80 caracteres, sem controle; único por organização sem caixa |
| `description` | não | ≤ 500 |
| `scope` | sim | `{all:true}` **ou** `{tags_any:[≤20], sites:[≤50 ids], models:[≤20 ids de modelo publicado]}` com ao menos uma lista não vazia; combinação por **E** entre listas e **OU** dentro de cada uma. Escopo vazio é recusado (nunca "tudo" por omissão) |
| `mode` | sim | `alert` · `fix_with_approval` · `fix_automatically` (P-47: só vale se T7 permitir; ver "Modo") |
| `frequency_seconds` | sim | 300 a 604 800 (reavaliação periódica; materializa a agenda `policy_evaluation`, T12) |
| `default_severity` | sim | `critical` · `medium` · `low` (Pergunta 5) |
| `max_data_age_seconds` | não | idade máxima da coleta/fato para valer; padrão 604 800 (7 d, provisório); acima disso `insufficient_data` |
| `rules` | sim | 1 a 200 regras (abaixo) |

Regra: `{id, title, severity?, kind, …campos do tipo, when?, remediation?, auto?}`. `id` `[a-z][a-z0-9_]{0,31}` único na revisão e **estável entre revisões** (o histórico e as exceções o referenciam). `title` ≤ 120.

| `kind` | Campos | Semântica (sobre a representação **sanitizada normalizada**) |
|---|---|---|
| `lines_present` / `lines_absent` | `lines:[1..50 de {text, match: exact\|regex}]` | cada linha precisa (não pode) existir; `exact` compara a linha inteira sem espaços nas pontas; **todas** precisam casar |
| `block_present` / `block_absent` | `open: regex`, `extent: {by:"indent"}\|{by:"delimiter", close: regex}`, `contains?: [linhas]`, `forbids?: [linhas]` | o bloco que abre em `open` existe e contém/não contém linhas. Delimitação **na regra** (o esquema de modelo v1 não define blocos; Pergunta 6) |
| `count` | `pattern: regex`, `min?`, `max?` (≥ 1 limite, ≤ 100 000) | número de linhas casadas |
| `fact` | `fact: nome`, `op`, `value?` | `equals`, `not_equals`, `present`, `absent`, `in` (≤ 20), `matches` (regex), `gte`/`lte` (só inteiros). Tipo do fato é o JSON de `asset_facts` (string, inteiro, booleano); tipo diferente do esperado é `error`, não `violation`. Sem comparação de versão de firmware na v1 |

`when` (opcional): lista de condições de `fact` (as mesmas); se falsa, a regra é `not_applicable`. `expected_text` não é campo: o "texto esperado" é a própria `lines`/`contains`. `evidence_lines` ≤ 20 por resultado (T3).

`remediation` (opcional): `{action: nome, params: {nome: valor-literal}}`. No **publicar**: a ação precisa existir em todo modelo nomeado em `scope.models` (sem `models`, é verificada por ativo na prévia de T5; ativo cujo modelo não a tem fica `violation` com `remediation_unavailable`, nunca aplicada); cada valor passa por `Param::accepts` do modelo; todo valor literal (e todo `text` de regra) passa pela varredura de segredos: suspeita ⇒ `400 secret_suspected` (parâmetro secreto **não existe** na v1; a mudança que exigiria segredo não é expressável, e o modelo não tem esse tipo). `auto: true` é o **opt-in por regra** (P-47); sem ele a regra nunca é corrigida automaticamente, qualquer que seja o `mode`.

### Estados

Revisão: `draft` → `published` (uma vez). Política (`policy_state`): `active` → `retired` (final). Em termos do roadmap: rascunho/publicada/retirada.

| Transição | Condição | Proibido (gatilho + `UPDATE` condicional + teste) |
|---|---|---|
| (nada) → `draft` rev. 1 | `policy.manage`; documento estruturalmente válido (o rascunho nunca guarda documento inválido; a publicação confere o resto) | dois rascunhos da mesma política (índice único parcial); criar em organização suspensa |
| `draft` editável | `PUT …/draft` com `If-Match` | editar `published`; mudar `rules[].id` já publicado para outra regra (aviso, não bloqueio: o id passa a ser regra nova) |
| `draft` → `published` | validação completa (compilar toda regex, ações, escopo, varredura), revisão = anterior + 1 sem lacuna, `published_by` = usuário atuante, escopo resolvido em lotes na avaliação (**sem teto de ativos**, DEC-015; o tamanho vira dado de simulação, T4) | publicar vazio, sem regra, com erro; republicar; voltar a `draft`; `UPDATE`/`DELETE` de revisão publicada (nem o dono: gatilho) |
| `active` → `retired` | `policy.manage`; interrompe avaliação nova, **preserva** resultados e histórico | reativar (final); excluir; publicar em política retirada |

Rascunho abandonado não se apaga: `DELETE …/draft` (só `draft`, só quem tem `policy.manage`) o remove; nada mais é apagável.

### Modo e automação (P-47)

`mode` e `auto` só **declaram intenção**. Correção automática acontece somente quando **todas** valem: organização com automação ligada (`write_policy`, T7), regra com `auto: true`, política `fix_automatically`, autorização de automação vigente cobrindo o ativo (T7) e a lista de travas de T5. Publicar uma política automática **não** liga nada e não exige TOTP; ligar a automação da organização exige (T7).

### Dados (migração 0200)

`policies` (identidade: id, organização, nome único sem caixa, criador), `policy_revisions` (id, política, `revision`, `status`, `row_version` (só do rascunho: +1 a cada `PUT`), `document` jsonb, `document_sha256`, autor, `published_at`; conteúdo congelado por gatilho depois de `published`; no máximo um `draft` por política; revisão = próxima), `policy_state` (política, `status active|retired`, `current_revision`, `retired_at/by`), `policy_exceptions` (id, política, regra ou nulo = todas, ativo, motivo ≤ 300, `valid_until` **obrigatório**, `created_by`, `revoked_at/by`). Exceção: validade ≤ 180 dias (provisório), no futuro; dentro da validade a regra vira `not_applicable (excepted)` (T3, nunca `compliant`).
RLS `FORCE`; runtime sem `UPDATE` de conteúdo, sem `DELETE` (salvo o `draft` por rotina). Rotinas `SECURITY DEFINER` com `search_path` fixo e `PTA20`: `policy_publish`, `policy_retire`, `policy_restore_draft`, `policy_draft_discard`.

### API (sob `/api/v1/organizations/{o}/`)

| Rota | Capacidade | Efeito |
|---|---|---|
| `GET policies` | `policy.read` | lista com cursor; filtros `status`, `q`, `mode`; revisão corrente, contagem de regras |
| `POST policies` | `policy.manage` | cria política + rascunho 1 (`Idempotency-Key`) |
| `GET policies/{p}` | `policy.read` | política, revisão corrente, rascunho existente; `ETag` = `row_version` do rascunho (incrementa a **cada** `PUT`; o `revision` do rascunho é o número da próxima revisão e não muda entre `PUT`s, logo não serve de ETag) ou, sem rascunho, `document_sha256` da revisão corrente |
| `GET policies/{p}/revisions` e `…/{n}` | `policy.read` | histórico e documento (cursor) |
| `GET policies/{p}/revisions/diff?from=&to=` | `policy.read` | diff de texto do JSON canônico (módulo 03-T15; sem lógica nova) |
| `PUT policies/{p}/draft` | `policy.manage` | substitui o rascunho (`If-Match`) |
| `POST policies/{p}/draft` | `policy.manage` | cria rascunho a partir de `{from_revision}` (restaurar versão; falha se já houver rascunho) |
| `DELETE policies/{p}/draft` | `policy.manage` | descarta o rascunho |
| `POST policies/{p}/publish` | `policy.manage` | publica (`If-Match` = `row_version` do rascunho que a pessoa viu); `409 policy_draft_changed` se o `row_version` atual difere do `If-Match` (alguém fez `PUT` depois), sob a trava da política; sem rascunho ⇒ `404`; `If-Match` ausente segue a convenção do CONTRATO-OND-03 |
| `POST policies/{p}/retire` | `policy.manage` | retira |
| `POST policies/{p}/duplicate` | `policy.manage` | nova política (`{name}`) com rascunho copiado da corrente |
| `GET|POST policies/{p}/exceptions`, `DELETE …/{e}` | `policy.read` / `policy.manage` | exceções; `POST` valida ativo no escopo da organização (outra organização `404`) |

Simulação, importação e geração por diferenças: [04-T4](04-T4-simulacao-importacao.md). Resultados e conformidade: [04-T3](04-T3-avaliacao.md).

### Matriz (T-04) das rotas desta tarefa

| Capacidade | Admin. global | Admin. org. | Operador | Leitor |
|---|---|---|---|---|
| `policy.read` | A | A | A | A |
| `policy.manage` | A* | A | — | — |

Células da matriz de teste: cada rota × 4 papéis × (própria, B, suspensa, vínculo revogado, sem sessão, sessão revogada). Operador com **grant** `change.apply` continua negado em `policy.manage` (capacidade não é grant).

### Auditoria (sem conteúdo do documento, só identificadores e contagens; DEC-105)

`policy.created|draft_updated|draft_discarded|published|retired|duplicated|draft_restored`, `policy_exception.created|revoked`; negadas e leitura do Administrador global sem vínculo (`policy.listed|read`).

### Invariantes de segurança

1. Regex só por `pattern::compile`; documento hostil (regex de 513 bytes, `(a+)+$` aceita e inofensiva, lookaround recusado, casamento vazio recusado) rejeitado **inteiro** na criação do rascunho, não só na publicação.
2. Escopo cruzado: `tags/sites/models/ativo` de outra organização ⇒ `404` (nunca "não encontrado em silêncio").
3. Nada de segredo: varredura na escrita; os campos livres (`title`, `text`, `params`, `reason`) têm tamanho e vocabulário limitados.
4. Revisão publicada congelada **no banco**: o teste conecta como runtime **e como dono** e tenta `UPDATE`/`DELETE`.
5. Concorrência: duas publicações simultâneas do mesmo rascunho produzem uma só revisão (trava por política, recalculo sob a trava).
6. Organização suspensa: leitura segue conforme DEC-067; criação/edição/publicação `403`.

### Provas exigidas

`tests/policies.rs` (banco descartável, `REQUIRE_DB=1`): ciclo completo e transições proibidas (cada uma por API e por SQL); revisão publicada intocável (dono incluso); escopo de outra organização; regex abusiva; `secret_suspected` com controle positivo; exceção sem validade/no passado/acima do teto recusada; corrida de publicação; **`PUT` após a leitura muda o ETag e a publicação com o ETag antigo recebe `409 policy_draft_changed` (e a com o novo, 200)**; idempotência (mesma chave, corpo diferente `409`); isolamento (RLS) entre duas organizações; matriz. **Mutações:** congelamento da revisão (gatilho), "uma só rascunho", validação do `models` do escopo, varredura de segredo, teto da exceção, `policy.manage` dada ao Operador.

### Riscos e dívidas previstas

Regras por bloco dependem de indentação e podem errar em CLIs com formatos próprios (documentar por modelo, E3 só no laboratório); política em vários escopos (Pergunta 4); `fact` sem comparação de versão limita regras de firmware (reservado).
