> Parte do [CONTRATO-OND-03](../CONTRATO-OND-03.md) (índice, convenções comuns e estado por tarefa). Um arquivo por tarefa: trilhas paralelas editam arquivos diferentes.

## Diff de texto (03-T15)

Fontes: [DECISOES](../../DECISOES.md) DEC-027, 105, 114 (P-01), 118, 126 (#4), 127 (P-14); [roadmap](../../superpowers/plans/2026-10-22-roadmap-produto-completo.md) 3.3 (Diff). Código: [`src/diff.rs`](../../../Tarantula-SERVER/src/diff.rs) (motor puro), [`src/diff_api.rs`](../../../Tarantula-SERVER/src/diff_api.rs) (rota). Contrato HTTP: [`admin.openapi.yaml`](../../../Tarantula-SERVER/protocol/admin.openapi.yaml), `POST /organizations/{organizationId}/diff`. **Esta etapa não toca o armazenamento de versões** (03-T12 ainda não existe): os dois textos vão no corpo. A comparação de versões e entre equipamentos (`/assets/{a}/versions[/{v}]`, `/diff` com referências) chamará a mesma função e acrescentará o contrato de referência a versões depois.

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

O cálculo roda em `spawn_blocking`, com a vaga presa à tarefa (se o cliente desistir, a vaga só volta quando a tarefa termina). Os valores estão em [`diff.rs`](../../../Tarantula-SERVER/src/diff.rs) e `diff_api.rs`; mudar um valor é mudar este contrato. Em compilação de depuração o algoritmo é muito mais lento: o orçamento de 2 s vale igual e estoura antes.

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

