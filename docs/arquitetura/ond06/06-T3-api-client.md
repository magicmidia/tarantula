> Parte do [CONTRATO-CLI](../CONTRATO-CLI.md) (índice, matriz de permissões, regras transversais, arquivos compartilhados e perguntas abertas). Um arquivo por tarefa: trilhas paralelas editam arquivos diferentes. **Contrato (06-T1) e implementação da crate (06-T3, ver "Implementação" no fim). Revisão do Sênior sim (credencial, TLS, parser de resposta): ainda não feita.**

## Crate `api-client` (06-T3)

Fontes: DEC-029/033/034/064, ARQUITETURA ("Recomenda-se REST/JSON sobre HTTPS… Mutação administrativa responde sucesso após commit… Comandos repetíveis têm chave idempotente… Erros expõem código estável…"), `protocol/admin.openapi.yaml` (214 operações, 11/11/2026), `src/auth.rs` (`idempotency_key`, `if_match_revision`, `bearer_hash`), `src/collections_cli.rs` (cliente `hyper` de loopback já existente: o padrão a **substituir**), `Tarantula-AGENT/src/enroll.rs` (cliente HTTPS sobre `tokio-rustls`: o padrão de TLS a reutilizar), [LICOES-REVISAO](../../desenvolvimento/LICOES-REVISAO.md). Código novo: `Tarantula-SERVER/crates/api-client/**` (crate `tarantula-api-client`; dono único: T3). Dependências: **nenhuma crate nova** (só o que o SERVER já fixa: `hyper`, `hyper-util`, `http-body-util`, `rustls`, `tokio-rustls`, `webpki-roots`, `ring`, `serde`, `serde_json`, `tokio`, `zeroize`).

### Princípios

- **Cliente escrito à mão** (roadmap 3.6), uma função tipada por `operationId`, **sem geração de código** e sem segunda fonte de verdade: a OpenAPI continua a única descrição; a cobertura é **provada por teste gerado dela** (abaixo). Quando o SERVER evolui de forma aditiva, o cliente continua funcionando.
- **Só transporte e forma.** O cliente não decide autorização, estado nem permissão (regra 1 do índice): devolve o que o SERVER disse, tipado. Não faz cache, não guarda fila de mutações, nunca reporta sucesso sem resposta `2xx` do SERVER (regra 2).
- **Nada de segredo vaza pelo cliente:** o token é `Secret` (`Zeroizing`, sem `Display`, `Debug` redigido), nunca entra em URL, mensagem de erro, `Debug` de requisição ou log; os *buffers* internos do `hyper` não são zerados (limite declarado, como já em `collections_cli.rs`).

### Configuração e transporte

| Item | Regra |
|---|---|
| URL base | `https://host[:porta]` **ou** `http://` **somente** para endereço literal de *loopback* (`127.0.0.0/8`, `::1`); `localhost` por nome é resolvido e só vale se **todos** os endereços forem de loopback. Sem usuário/senha, consulta ou fragmento na URL; o prefixo `/api/v1` é do cliente. Qualquer outra combinação ⇒ erro de configuração (a senha e o token nunca cruzam rede em claro; mesma regra de `collections_cli.rs`). |
| TLS | `rustls` + `ring`, raízes `webpki-roots` mais `ca_file` PEM opcional como âncora adicional; **sem** a loja de certificados do sistema e **sem** opção de "ignorar certificado" (limitação declarada, índice). TLS ≥ 1.2. |
| Credencial | `Authorization: Bearer <valor>`: sessão (64 hex) ou token de serviço (`tsa_…`); o cliente só valida a forma, **não** os distingue na lógica. Vinculada à **origem** (`esquema://host:porta`) em que foi emitida: enviar a outra origem é erro (T4 armazena a origem; o cliente a confere). |
| Redirecionamentos | **nunca seguidos** (um `3xx` é erro `UnexpectedRedirect`): o bearer não pode seguir para outro host. |
| Tempos (**PROVISÓRIO**, configuráveis) | conexão 10 s; resposta de JSON 30 s; *download* e exportação 10 min (a exportação de ativos tem teto de 10 min no SERVER). |
| Tamanhos (**PROVISÓRIO**) | corpo de resposta JSON ≤ **16 MiB**; exceder ⇒ `ResponseTooLarge`, falha **visível** (nunca truncar em silêncio). *Download*/exportação entregam um fluxo ao chamador (sem carregar tudo na memória). Corpo enviado: o do SERVER por rota (≤ 256 KiB na maioria; CSV de importação por arquivo). |
| Cabeçalhos | `Accept: application/json, application/problem+json`; `User-Agent: tarantula-cli/<versão>`; `X-Client-Info: tarantula-cli <versão> <SO>` **só** no `login` (informativo; o SERVER guarda na lista de sessões). |
| Proxy de saída | não suportado na v1 (declarado). |
| Versão | o cliente fala `/api/v1`. `GET /api/v1` (`{name, api_version}`, sem sessão) é o *handshake* de `doctor`/`status`; versão principal desconhecida ⇒ `UnsupportedApiVersion` (regra 7). |

### Superfície tipada

- Um módulo por área (espelha os tags/arquivos da OpenAPI): `auth`, `users`, `instance`, `organizations`, `members`, `assets`, `agents`, `credentials`, `sites`, `collections`, `schedules`, `policies`, `alerts`, `notifications`, `changes`, `retention`, `git`, `audit`, `models`, `service_accounts`, … Cada operação é um método `async` com **tipos de entrada e de saída próprios** (`serde`), por exemplo `client.sites().list(&org, ListSites { cursor, limit, q })` e `client.sites().update(&org, &id, &rev, SiteUpdate { … })`.
- **Resposta tolerante** (DEC-064; ARQUITETURA "preservar campos/enum desconhecidos"): campos desconhecidos são ignorados; *enum* desconhecido é preservado (`Other(String)`), nunca erro; campo **obrigatório** ausente ⇒ `MalformedResponse` (CLI: código 10). Entrada rejeitada pelo cliente só por forma (tamanho, charset do caminho); nada de regra de negócio.
- **Leitura com revisão:** `get` e `update`/`replace` devolvem `Versioned<T> { value, etag }`; o `etag` é o texto do cabeçalho `ETag` (revisão entre aspas, ex. `"3"`).
- **Página:** `Page<T> { data, next_cursor }`; `cursor` opaco (nunca interpretado), `limit` 1–100. Auxiliar `pages(…)` devolve um fluxo que segue `next_cursor` até acabar **ou até um teto do chamador** (`MaxItems`, padrão **10 000**, **PROVISÓRIO**): ao atingi-lo devolve `truncated = true` (a CLI mostra e sai com 13; nunca descarta em silêncio, [LICOES](../../desenvolvimento/LICOES-REVISAO.md) 6).
- **Aceito (`202`):** `Accepted<T> { receipt, location }`; o cliente **não espera conclusão**. Há `poll_until(…)` só como conveniência de `--wait` (estados finais vindos do SERVER; teto de tempo do chamador; nunca infere).

### Idempotência automática

- Toda operação cuja OpenAPI traz `Idempotency-Key` recebe uma chave **gerada uma vez por operação lógica**: 128 bits de `ring::rand::SystemRandom`, 32 hexadecimais minúsculos (cabe em 1–128 caracteres ASCII gráficos, `auth::idempotency_key`). O chamador pode fornecê-la (`--idempotency-key`) para retomar após queda do processo.
- **Repetições** (mesma chave, mesmo corpo): apenas em (a) falha de conexão **antes** de qualquer byte da requisição ser enviado, (b) `503`/`429` com `Retry-After` ≤ 30 s, (c) **falha ambígua** (tempo esgotado ou conexão fechada depois do envio): até 2 repetições com recuo exponencial 1 s, 2 s, **PROVISÓRIO**. Resposta `4xx` (exceto `429`), `409` e `412` **nunca** são repetidas. Depois de uma falha ambígua sem sucesso, o erro devolvido diz `outcome_unknown` e **a chave**, para a pessoa repetir conscientemente.
- Operações `x-idempotent-by-nature` (sem chave): repetíveis nos mesmos casos; leituras (`GET`) repetem em (a) e (b).
- Mesma chave com corpo diferente ⇒ `409` do SERVER (mostrado como erro de conflito; o cliente nunca reaproveita chave para outro corpo).
- Mutação que **cria segredo** (emitir token, enrollment grant): o replay devolve `null` no segredo (SERVER); o cliente não o inventa nem o guarda.

### `If-Match` (concorrência otimista)

Métodos de `PATCH`/`PUT`/`DELETE` com revisão exigem `Revision` (a `ETag` lida) como parâmetro **obrigatório de tipo**: não compila sem. `412 Precondition Failed` ⇒ `RevisionConflict` e `428` ⇒ `RevisionRequired`; **nunca** "tentar de novo com a revisão nova" dentro do cliente (a decisão é da pessoa; a CLI oferece `--if-match` explícito e, em `PATCH`, lê a revisão atual e a mostra, T4). Para as 214 operações atuais a necessidade de `If-Match` e de `Idempotency-Key` é lida do **parâmetro declarado na OpenAPI** (o teste de cobertura confere).

### Problem Details tipado

`Error` é um *enum* fechado: `Problem(Problem)` (corpo `application/problem+json` do SERVER: `status`, `code`, `title`, `detail`, `errors` campo→código curto, contadores extras como `limit`, `Retry-After` em segundos), `Transport(…)` (DNS, TCP, TLS, tempo esgotado, URL), `Redirect`, `ResponseTooLarge`, `MalformedResponse`, `UnsupportedApiVersion`, `OutcomeUnknown { key }`, `Config(…)`. Um erro que não veio como Problem Details do SERVER (corpo de proxy, HTML) é `Transport`/`MalformedResponse`, **nunca** repassado cru (pode ser texto hostil; regra 9). `errors` e `code` são vocabulário estável da API: o cliente **não os reinterpreta**; a CLI traduz para código de saída por `status` ([T4](06-T4-cli.md)). O texto de `detail` é sanitizado para o terminal só na camada de apresentação (T4/T5), não aqui.

### Cobertura gerada da OpenAPI

Teste `tests/coverage.rs` da crate (sem banco): lê `protocol/admin.openapi.yaml` com o leitor já usado por `tests/contract.rs` (o SERVER lê o YAML sem biblioteca; o cliente reutiliza o mesmo padrão, **sem** crate de YAML) e falha se (a) alguma `operationId` não tem método no cliente (tabela `OPERATIONS: &[(&str, Method, &str)]` gerada à mão **e conferida** por este teste, nunca confiada), (b) o método/rota do cliente difere da OpenAPI, (c) a operação declara `Idempotency-Key`/`If-Match` e o método não os recebe, (d) existe método sem operação. A tabela cresce a cada onda por **uma linha** por operação; o **T7** (`check_parity.py`) confere o mesmo conjunto por fora.

### Provas exigidas

- **Contra o SERVER real**, sem mock do SERVER: testes de integração sobem a `router()` do SERVER (como `tests/administration_without_web.rs`) em soquete de loopback com banco descartável (`TARANTULA_TEST_REQUIRE_DB=1`, `tarantula_api_client_*`) e rodam o cliente por HTTP de verdade (o SERVER não depende do cliente: sem ciclo; o SERVER é *dev-dependency* da crate). Cenários: criar com a mesma chave duas vezes ⇒ um efeito, mesma resposta; mesma chave com outro corpo ⇒ `409`; `update` com revisão antiga ⇒ `RevisionConflict` e nada alterado; cursor atravessa três páginas sem repetir nem pular item; Problem Details tipado para `400` com `errors`, `401`, `403`, `404`, `409`, `422`, `429` com `Retry-After`, `503`; resposta com campo extra e *enum* novo tolerada; campo obrigatório ausente ⇒ `MalformedResponse`.
- **Falha injetada:** servidor de teste (processo auxiliar) que fecha a conexão depois de receber o corpo: o cliente repete com a **mesma chave** e o SERVER real mostra **um** efeito; que fecha antes de receber: repete; que responde `503` com `Retry-After`; que redireciona (`302`) ⇒ `Redirect`, **sem enviar o bearer ao destino** (o teste confere o que o alvo recebeu, com controle positivo: sem redirecionamento o bearer chega ao host configurado).
- **Segredo:** token plantado nunca aparece em `Debug`/`Display` de erro, nem em URL, nem no que o servidor de teste recebeu fora de `Authorization` (varredura com controle positivo, [LICOES](../../desenvolvimento/LICOES-REVISAO.md) 9); `http://` para host não-loopback recusado antes de qualquer byte.
- **TLS:** certificado de raiz desconhecida ⇒ erro; com `ca_file` correto ⇒ aceito; nome errado ⇒ erro (par negativo e positivo com a PKI de teste já existente do SERVER).
- **Mutações provadas (até 8):** (M1) repetição com chave nova; (M2) seguir redirecionamento; (M3) aceitar `http` fora do loopback; (M4) `update` sem `If-Match`; (M5) tratar `409`/`412` como repetível; (M6) `Debug` do token em claro; (M7) truncar página em silêncio ao atingir o teto; (M8) aceitar corpo > 16 MiB. Quebrar, rodar `api_client`, restaurar, conferir por hash.

### Dívidas e riscos

- **Derivação da OpenAPI:** tipos escritos à mão podem divergir do esquema; o teste de cobertura trava rota/método/cabeçalhos, **não** cada campo. Mitigação: testes de ida e volta contra o SERVER real por área e o T8; campo novo opcional do SERVER não quebra.
- Sem proxy de saída, sem loja de certificados do sistema, sem HTTP/2 (HTTP/1.1 basta para REST administrativo).
- `Idempotency-Key` repetida depois de reinício do processo só se a pessoa a fornecer; o cliente não persiste chaves (decisão: simplicidade; o `outcome_unknown` mostra a chave).

## Implementação (06-T3): o que entrou, provado, não provado, dívidas

Estado: **crate `tarantula-api-client` implementada e testada (E1: Windows, banco descartável em loopback); revisão do Sênior (credencial, TLS, parser de resposta) ainda não feita.** Nenhuma dependência nova: o `Cargo.lock` só ganhou o membro (versões exatas do SERVER; `hyper`, `hyper-util`, `http-body-util`, `rustls`, `tokio-rustls`, `webpki-roots`, `ring`, `serde`, `serde_json`, `tokio`, `zeroize`; *dev*: `tarantula-server`, `axum`, `sqlx`, `totp-rs`, `tower`, `tempfile`). Sem migração, sem OpenAPI alterada. Fontes dos números: os comandos citados, em 11/11/2026.

### O que entrou (`Tarantula-SERVER/crates/api-client/`)

| Arquivo | Conteúdo |
|---|---|
| `src/config.rs` | `Config` (URL base só com origem; `http://` só loopback; credencial com forma validada e **origem** conferida; `ca_pem`; tempos 10 s/30 s/10 min/60 s ocioso e teto de 16 MiB **PROVISÓRIOS** e configuráveis) |
| `src/transport.rs` | HTTP/1.1 sobre TCP ou `tokio-rustls` (`webpki-roots` + `ca_pem`, sem opção de pular verificação, sem loja do sistema, sem proxy, **sem seguir redirecionamento**), uma conexão por troca (`Connection: close`), corpo enviado zerado ao descartar, falha classificada em **antes/depois** do primeiro byte |
| `src/client.rs` | `Client`, `Call`, repetição (regras abaixo), chave de idempotência gerada **uma vez** e reutilizada, `If-Match`, `Download` em fluxo, `api_info()` (handshake `GET /api/v1`, versão ≠ `v1` ⇒ `UnsupportedApiVersion`) |
| `src/error.rs` | `Error` (`Config`, `InvalidInput`, `Transport`, `Redirect`, `ResponseTooLarge`, `MalformedResponse`, `UnexpectedStatus`, `UnsupportedApiVersion`, `Problem`, `OutcomeUnknown{key}`), `Problem` + `ProblemKind` (400, 401, 403, 404, 409, 412 `RevisionConflict`, 413, 422, 428 `RevisionRequired`, 429, 5xx), `sanitize_for_terminal` |
| `src/secret.rs`, `src/idempotency.rs`, `src/page.rs` | `Secret` (`Zeroizing`, `Debug` redigido, comparação em tempo constante); `IdempotencyKey` (128 bits), `Revision` (ETag entre aspas); `Page`, `Versioned`, `Accepted`, `Pager`/`collect_pages` (teto 10 000, `truncated`, ciclo de cursor é erro), `poll_until` |
| `src/operation.rs`, `src/operations.rs` | a tabela `OPERATIONS`: **239 linhas** (224 + as 15 da descoberta, 05-T2, acrescentadas em 11/11/2026) (uma por `operationId`: método, rota, `Idempotency-Key`, `If-Match`, `x-idempotent-by-nature`, `x-read-only`, `security`, `x-service-access`) |
| `src/api/*.rs` (21 áreas; `discovery.rs` é a da descoberta), `src/models.rs` | **239 métodos** `Client::<operationId em snake_case>` com tipos de entrada e de saída; ~6 000 linhas de modelos |
| `tests/coverage.rs`, `wire.rs`, `tls.rs`, `live.rs`, `tests/support/` | provas abaixo |

- **Verificador de portas (05-T4), acrescentado depois:** 4 métodos em `src/api/discovery.rs` (`list_port_checks`, `create_port_check`, `get_port_check`, `cancel_port_check`), as 4 linhas de `OPERATIONS` e os modelos `PortCheck*` (enums abertos com `Other`). `createPortCheck` devolve `Accepted<PortCheckReceipt>` (202, com chave); `getPortCheck`/`cancelPortCheck` devolvem `Versioned<PortCheck>` e o cancel leva `If-Match` sem chave (idempotente por natureza). Prova: `tests/coverage.rs` e 1 teste de fio (`a_port_check_is_accepted_not_done_and_its_cancel_carries_the_revision`: corpo sem membros vazios, chave só no `POST`, `If-Match` no cancel, estado desconhecido tolerado). `cargo test -p tarantula-api-client`: 16+6+8+3+26 passaram, 0 falhas (11/11/2026).
- **Descoberta (05-T2), acrescentada depois:** `src/api/discovery.rs` com 15 métodos (`list/create/get/update/remove_discovery_scope`, `list/create/get/cancel_discovery_run`, `list_discovery_run_candidates`, `list/get/ignore/restore/register_discovery_candidate`), as 15 linhas de `OPERATIONS` e os modelos `Discovery*` (aberto: enum desconhecido vira `Other`; `evidence`, `observations` e `summary` são `serde_json::Value`, dado da rede a mostrar como texto). `createDiscoveryRun` devolve `Accepted<DiscoveryRunReceipt>` (202); as demais com `ETag` declarado devolvem `Versioned<T>`; `cancelDiscoveryRun` é `x-idempotent-by-nature` (`If-Match`, sem chave) e as quatro mutações de escopo/candidato levam chave e `If-Match`. Prova: `tests/coverage.rs` (239) e 2 testes de fio (`create_discovery_run` repetido com a mesma chave e corpo; `update_discovery_scope` com `If-Match`, `null` explícito e estado desconhecido tolerado).
- **Topologia (05-T5), acrescentada depois:** `src/api/topology.rs` com 14 métodos (`get_topology_graph`, `list/create/get/update/delete/resolve_topology_link(s)`, `list_topology_nodes`, `bind/unbind_topology_node`, `refresh_topology`, `get/put_topology_settings`, `get_asset_neighbors`), as 14 linhas de `OPERATIONS` e os modelos `Topology*` (enums abertos com `Other`; o que o vizinho anuncia é dado da rede). `refresh_topology` devolve `Accepted<TopologyRefreshResult>` (202, com `refused` e o motivo de cada ativo; o `409` "nada entrou" é erro tipado); `get_topology_graph` devolve o grafo **sem** `Versioned`: o `ETag` dele é um validador de cache (`<revisão>.<obsoletos>.<hash>`), não uma revisão para `If-Match`. Link, configuração e as mutações com `ETag` inteiro devolvem `Versioned<T>`; bind/unbind e `get_asset_neighbors` não declaram `ETag`. Prova: `tests/coverage.rs` e 2 testes de fio (`refresh_topology` repetido com a mesma chave e corpo, motivo desconhecido tolerado; `update_topology_link` com `If-Match` e confiança desconhecida tolerada, e a leitura do grafo com `ETag` que não é revisão).

### Decisões de implementação (o Gerente confirma ou corrige)

1. **Métodos planos, sem fachadas por área:** `client.list_sites(&org, &ListSitesQuery{…})`, não `client.sites().list(…)`. O nome é `snake_case(operationId)`, o que o teste de cobertura confere mecanicamente (método sem operação e operação sem método falham). Os arquivos de `src/api/` seguem as áreas do contrato.
2. **Escrita dos tipos:** o primeiro texto de `models.rs`, `operations.rs` e `src/api/` saiu de um *script* descartável (não versionado) que leu a OpenAPI; desde então é **mantido à mão** (nenhuma geração em tempo de compilação, e a OpenAPI continua a única descrição). Regras: `enum` de texto ⇒ tipo aberto com `Other(String)`; `oneOf` de `$ref` ⇒ *enum* `untagged`; `oneOf` inline e objeto livre ⇒ `serde_json::Value`; objeto com `additionalProperties` ⇒ `BTreeMap`; campo desconhecido ignorado; obrigatório ausente ⇒ `MalformedResponse`; senha, TOTP, `token` e `enrollment_token` ⇒ `Secret`. Parâmetro de consulta com `enum` é `String` (o SERVER valida).
3. **Nulo × ausente:** em corpos de pedido, campo opcional e anulável é `Option<Option<T>>` (`Some(None)` envia `null`), **exceto** nos esquemas com `clear_fields` (ativo, site, credencial, AGENT, instância): ali o campo é `Option<T>` e se limpa por `clear_fields`. Motivo: `tests/live.rs` mostrou que o SERVER lê `management_ip: null` como "ausente" (a edição passa e o campo **não** é limpo), o que enganaria quem lê o tipo.
4. **`Versioned<T>` só onde a OpenAPI declara `ETag` (101 operações).** Onde ela não declara (criar/editar/excluir/restaurar ativo, por exemplo) o método devolve o próprio objeto, cujo membro `revision` vira `Revision::parse(&revision.to_string())`. **Achado para o dono da OpenAPI (T9):** a OpenAPI declara `ETag` de forma assimétrica (só na leitura do ativo, não na criação nem na edição); se o SERVER envia o cabeçalho nelas, é só declarar. `"0"` é uma revisão válida de leitura (`getRecoveryMaterialState` com material inexistente); a OpenAPI diz `^"[1-9]…"` só para `If-Match`.
5. **Repetição (diferenças e precisões em relação ao texto do contrato):** repete-se com a **mesma chave**, no máximo 2 vezes, só (a) antes do primeiro byte (DNS, conexão, tempo de conexão; **não** erro de certificado), (b) `429` com `Retry-After` ≤ 30 s em **qualquer** operação (o SERVER não a executou), `503` com `Retry-After` ≤ 30 s em leitura e em mutação com chave ou `x-idempotent-by-nature`, (c) falha ambígua (tempo esgotado ou conexão fechada depois do envio) **só** em mutação com chave ou `x-idempotent-by-nature` (as 28 com `x-idempotent-by-nature` e as com chave; leituras e `POST` somente-leitura **não** repetem em (c), como no contrato). Depois de (c) sem sucesso: `OutcomeUnknown{key}` (`key = None` quando a operação não tem chave). Hoje a única mutação sem chave **e** sem `x-idempotent-by-nature` é `login`: nunca é reenviada depois de ambígua.
6. **`UnexpectedStatus{status}`** foi acrescentado à lista de erros do contrato: um `4xx/5xx` que não é Problem Details (HTML de proxy) vira isso, sem repassar o corpo.
7. **`sanitize_for_terminal` aqui e na apresentação:** o contrato deixava a sanitização para T4/T5; a crate a exporta e o `Display` de `Error`/`Problem` a aplica (ESC, C0/C1, CSI, OSC, DCS/SOS/PM/APC com o conteúdo, bidirecionais), mantendo **crus** os campos (`detail`, `title`) para quem quer o texto original.
8. **Cobertura sem dependência de YAML:** `tests/coverage.rs` lê `protocol/admin.openapi.yaml` por linhas (o mesmo padrão de `tests/contract.rs`); não depende do `check_parity.py` (T7), que confere o mesmo conjunto por fora. Há um teste do próprio teste (deriva simulada de método, rota, cabeçalho, `security`, linha faltante e sobrando) e outro com fatos conhecidos do documento.
9. **Harness dos testes com o SERVER real:** `tests/live.rs` inclui por `#[path]` o `tests/common` e o `tests/org_fixture` do SERVER (sem cópia, sem ciclo: o SERVER não depende do cliente). **`tools/verificar.py` ainda não conhece a crate**: o Integrador acrescenta `"api-client": ("tarantula-api-client", "Tarantula-SERVER/crates/api-client")` a `CRATES` (e, se quiser, o mapa de suítes). Rodei `live` com um *script* descartável que usa o próprio `RunDatabases` do `verificar.py` (banco clonado do modelo, apagado ao fim).

### Provado (executado)

- `cargo fmt --all -- --check`: sem diferenças. `cargo clippy -p tarantula-api-client --all-targets --offline -- -D warnings`: 0 avisos.
- `cargo test --offline -p tarantula-api-client --lib --test wire --test coverage --test tls`: **16 + 23 + 6 + 3 = 48 passaram (em 11/11/2026, com as 15 da descoberta), 0 falharam, 0 ignorados.** `live` com `TARANTULA_TEST_REQUIRE_DB=1` em banco descartável de loopback: **8 passaram, 0 ignorados**, bancos removidos.
- **Cobertura:** as 239 operações da OpenAPI têm linha e método; método, rota, `Idempotency-Key`, `If-Match`, `x-idempotent-by-nature`, `x-read-only`, `security` e `x-service-access` conferem; cada método usa a **própria** linha; método de `If-Match` recebe `&Revision` e o envia; nada sobra.
- **Idempotência:** conexão fechada depois do corpo (falso) e, contra o SERVER real, um *proxy* que deixa o SERVER executar e engole a resposta: o cliente repete com a **mesma chave** e o SERVER mostra **um** efeito (um só site, mesmo id); operação nova ⇒ chave nova; mesma chave e outro corpo ⇒ `409`; falha que não se resolve ⇒ `OutcomeUnknown` com a chave e 3 requisições com a mesma; chave dada pela pessoa é a enviada; `login` não é reenviado; `429`/`503` com `Retry-After` conforme a regra 5, `429` com `Retry-After` > 30 s relatado e não esperado.
- **`If-Match`/ETag:** o cabeçalho sai com a revisão dada; `412` (falso e real) ⇒ `RevisionConflict`, **uma** requisição, nada alterado no SERVER; ETag ausente ou fraco ⇒ `MalformedResponse`.
- **Cursor:** 3 páginas (2+2+1) sem repetir nem pular, no falso e no SERVER real; teto ⇒ `truncated`; cursor que volta ⇒ erro.
- **Problem Details:** `400` com `errors`, `401`, `403`, `404` (inclusive de outra organização: IDOR), `409`, `412`, `413`, `422`, `428`, `429` com `Retry-After` real, `5xx`, cada um uma requisição; corpo que não é Problem (HTML, JSON sem `code`, tipo errado) ⇒ `UnexpectedStatus`, sem vazar o texto; texto hostil (ESC, OSC 52) cru no campo e limpo no `Display`.
- **Tolerância:** membro novo e *enum* novo (`Other`) lidos; obrigatório ausente ⇒ `MalformedResponse`.
- **Segredo:** token plantado nunca aparece em `Debug`/`Display` de erro, de configuração ou de resposta; no que o servidor recebeu aparece **uma** vez, em `Authorization` (controle positivo), nunca na URL nem no corpo; `login` e o handshake não levam o `Authorization` mesmo com credencial configurada; senha só no corpo do `login`; sem credencial nada sai; segmento de caminho com `/`, `..`, `?`, `%` é recusado antes de qualquer byte.
- **Redirecionamento:** `301/302/303/307/308` ⇒ `Redirect`, o bearer chegou ao host **configurado** (controle) e **nada** ao destino (0 conexões); nunca repetido.
- **TLS (PKI de teste com `openssl`):** raiz desconhecida ⇒ `UnknownIssuer` (uma tentativa, nenhuma requisição, nenhum bearer enviado); outra autoridade ⇒ idem; a autoridade certa em `ca_pem` ⇒ aceito (por IP e por `localhost`); certificado de outro nome ⇒ `NameMismatch`; `ca_pem` vazio ou inválido ⇒ erro de configuração. `http://` fora do loopback recusado já na URL (`192.0.2.1`, `10.x`, `0.0.0.0`, nome público).
- **Limite:** corpo no limite aceito e 1 byte acima ⇒ `ResponseTooLarge`, com e sem `Content-Length`; *download* em fluxo e o que acaba antes do prometido é **erro**, nunca arquivo curto.
- **Contra o SERVER real:** token de serviço emitido (valor uma vez; repetição ⇒ `token: null`), usado como credencial, `429` com `Retry-After` do limitador e o cliente que **espera** e conclui (e o que não espera quando o teto é menor); ciclo do ativo (criar, editar com `clear_fields`, desativar, excluir, restaurar), exportação CSV em fluxo e a mesma CSV enviada de volta em *dry-run*; **68 das 239 operações** (as 15 da descoberta só por teste de fio, `tests/wire.rs`, não pelo SERVER real) ao SERVER real (contagem do `tests/live.rs`, 11/11/2026), das quais ~55 leituras de cada área.

### Mutações (8, só predicados de segurança): todas mortas

Cada uma aplicada sozinha, rodadas `lib`, `wire`, `coverage` e `tls`, arquivo restaurado e conferido por SHA-256 (idêntico), em 11/11/2026:

| # | Mutação | Morta por |
|---|---|---|
| M1 | repetição regenera a chave | `a_repeated_mutation_carries_the_same_key…`, `an_unsettled_mutation…`, `silence_is_a_timeout…`, `throttling_and_unavailability…` |
| M2 | `3xx` deixa de ser recusado | `a_redirect_is_an_error_and_the_bearer_goes_nowhere_else` |
| M3 | `http://` aceito fora do loopback | `config::tests::plain_http_is_only_for_loopback`, `http_on_a_loopback_name…` |
| M4 | `prepare` não envia o `If-Match` | `an_update_sends_the_revision_it_was_given…` |
| M5 | `409`/`412` repetidos | `an_update_sends_the_revision…`, `refusals_are_typed_and_never_repeated` |
| M6 | `Debug` do `Secret` em claro | `secret::tests::a_secret_is_never_printed`, `the_credential_never_leaves…`, `login_and_the_handshake…` |
| M7 | teto de página sem `truncated` | `page::tests::the_ceiling_is_reported…`, `a_cursor_list_is_walked…` |
| M8 | corpo > limite aceito | `an_answer_over_the_limit_fails_visibly…` |

**Sobreviventes declarados (não mutados):** (a) o corte por `Content-Length` declarado em `Reply::collect` é redundante com o `Limited` (o teste cobre os dois casos, declarado e não declarado; só o `Limited` foi mutado); (b) a falta de `.if_match(revision)` num **método** (não em `prepare`) é pega por `coverage.rs` (e por `prepare`: `InvalidInput`), duas camadas deliberadas; (c) a conferência, na hora de conectar, de que **todos** os endereços de `http://localhost` são loopback não tem teste (exigiria injetar um resolvedor): defesa em profundidade sobre a regra da URL, que tem.

### Não provado, dívidas e limites declarados

- **Tipos × SERVER:** o teste de cobertura trava rota, método e cabeçalhos, **não** cada campo. Dos 239 métodos, 68 foram chamados ao SERVER real e a maioria das leituras voltou com lista **vazia**: os itens foram lidos de verdade só para `Site`, `Asset`, `Membership`, `Organization`, `ServiceAccount`, `ServiceToken(Issued)`, o catálogo de papéis, `Identity` e as configurações lidas. Um modelo errado nas outras áreas (políticas, agendas, alertas, mudanças, Git, notificações, coletas, AGENT, **descoberta**) só aparece quando uma trilha as exercitar (T4/T8): trate como risco aberto e, ao achar, corrija o tipo **e** acrescente a prova em `live.rs`.
- **`Versioned` estrito:** se o SERVER omitir o `ETag` que a OpenAPI declara, a leitura falha como `MalformedResponse(MissingRevision)`; nas 3 leituras que a prova exercitou isso não ocorreu (a de `recovery-material` devolve `"0"`).
- **TLS:** `Expired`, `NotYetValid`, `Revoked` e TLS 1.2 × 1.3 estão mapeados mas **sem teste**; sem nome DNS público (só IP e `localhost`); sem proxy, sem a loja de certificados do sistema, sem HTTP/2, sem *keep-alive* (uma conexão por troca: custo de um *handshake* por chamada, aceitável para administração).
- **Tempos e tetos PROVISÓRIOS:** 10 s, 30 s, 10 min, 60 s ocioso, 16 MiB, 1 s/2 s de recuo, 30 s de `Retry-After`, 10 000 itens. Os 3 *downloads* (`exportOrganizationAssets`, `downloadAgentLogs`, `downloadProblemReport`) entregam fluxo; os demais corpos passam por `ResponseTooLarge`.
- **Memória:** `Secret` e o corpo do pedido são zerados ao descartar; os *buffers* internos do `hyper`, do `serde_json` e os valores de cabeçalho **não** são (limite declarado, como em `collections_cli.rs`). `limit` (1–100) e o tamanho de cada campo não são validados pelo cliente: o SERVER recusa.
- **Chave de idempotência** não é persistida: depois de reinício só se a pessoa a der (`with_idempotency_key`); o `OutcomeUnknown` a mostra.
- **Verificação por script:** `verificar.py run --afetados` **não** foi usado porque a crate não está na tabela `CRATES` (decisão 9); o resultado acima vem de `cargo` direto e do *script* descartável.
- **Pontos para o Gerente:** confirmar as decisões 1, 3, 4 (e levar o achado de `ETag` assimétrico ao dono da OpenAPI), 5 e 7; incluir a crate em `tools/verificar.py`; a revisão do Sênior (credencial, TLS, parser) fica por fazer.

### Revisão do Sênior (REV2)

Trilha `rv2`, 11/11/2026.

**Corrigido (testes de fio em `tests/wire.rs`, unidade em `error.rs`/`page.rs`):**

1. **Depois de qualquer tentativa ambígua numa mutação, nenhum final que não seja `2xx` a resolve.** Uma mutação cuja primeira tentativa pode ter chegado ao SERVER (conexão que cai ou estoura depois do envio) e cuja repetição recebe `409`, `412` (a revisão mudou porque a primeira **foi** aplicada), `422`, `429`/`503` esgotados (ou um erro de proxy) é `Error::OutcomeUnknown { key, cause, later }`: `cause` é a falha ambígua, `later` o status que veio depois, `key` a chave que a pessoa repete (ou `None` nas 28 operações `x-idempotent-by-nature`, que não têm). Controles no mesmo teste: as mesmas respostas **sem** a tentativa ambígua são o `Problem` de sempre; `2xx` depois da ambígua é sucesso; uma leitura nunca vira desfecho desconhecido.
2. **Mutação com `2xx` e corpo ilegível** (JSON inválido, tipo de mídia errado, `ETag` ausente, `Location` de outro *host*, corpo acima do teto) é `Error::AppliedUnreadable { key, status, cause: Unreadable }`: aplicada, resposta ilegível, **com a chave e o status**, nunca um erro sem chave. Não é repetida (1 requisição). Controles: a mesma falha numa **leitura** continua `MalformedResponse`/`ResponseTooLarge`; a resposta legível da mutação é valor. O teste `accepted_work_is_a_receipt…` mudou: a `Location` estrangeira de um `202` agora é `AppliedUnreadable`.
3. **`Pager`:** página **vazia com `next_cursor`** é `MalformedResponse(EmptyPageWithCursor)` (antes só o cursor **repetido** era erro: um servidor que muda o cursor a cada página vazia andava para sempre); lista vazia sem cursor é lista vazia (controle).
4. **`Display` dos enums abertos** (`Other(String)`, macro `open_enum!`) passa por `sanitize_for_terminal`; `as_str()` e a serialização guardam o texto exato do SERVER.
5. **`sanitize_for_terminal`** remove também U+061C, U+2028/2029, largura zero (U+200B..200F, U+2060..2064), BOM, hífen opcional, U+180E e os isolados *bidi* completos (U+2066..206F).

Mudança de contrato do crate: `OutcomeUnknown` ganhou o campo `later`; `AppliedUnreadable` e `Unreadable` são novos e exportados. O `x-service-access` de `createDiscoveryScope`, `updateDiscoveryScope` e `removeDiscoveryScope` virou `denied` nas linhas de `operations.rs` (a trilha de descoberta REV2 o exige).

**Mutações (5, só predicados de segurança; quebrar, rodar `lib` e `wire`, restaurar, conferir por SHA-256):**

| # | Mutação | Morta por |
|---|---|---|
| C1 | `settle` devolve o erro como veio (sem `OutcomeUnknown` depois da tentativa ambígua) | `after_an_ambiguous_attempt_no_answer_that_is_not_a_2xx_settles_the_outcome` |
| C2 | `unreadable` deixa de transformar o corpo ilegível de uma mutação `2xx` | `a_mutation_answered_2xx_whose_answer_cannot_be_read…` e `accepted_work_is_a_receipt…` |
| C3 | `Pager` aceita página vazia com `next_cursor` | `page::tests::an_empty_page_that_names_a_next_page_is_an_error…` (a primeira versão do teste **não terminava** com a mutação: o servidor falso nunca acabava; agora ele é limitado e a asserção falha) |
| C4 | `Display` dos enums abertos sem `sanitize_for_terminal` | `an_unknown_value_of_an_open_enum_is_terminal_safe…` |
| C5 | `sanitize_for_terminal` sem U+2028/2029 e U+061C | `error::tests::invisible_format_characters_are_removed_too` e o teste dos enums |

Todas **mortas**. **Não mutados:** a chave em `OutcomeUnknown`/`AppliedUnreadable` (coberta por asserção, não por mutação) e o corte de `later`.

**Não provado / dívidas:**

- `tests/coverage.rs` falha hoje por **operações de topologia** (`bindTopologyNode`, `createTopologyLink`, `deleteTopologyLink`, `getAssetNeighbors`, `getTopologyGraph`) que estão na OpenAPI da main e **sem linha** em `operations.rs`: é da trilha de topologia do `api-client` (fora desta). As linhas de descoberta que mudei passam.
- Uma falha **de leitura do corpo** de um `2xx` no meio da transferência (conexão cai) continua sendo tratada como falha ambígua e repetida com a mesma chave (o SERVER repete o resultado); só o corpo ilegível **inteiro** vira `AppliedUnreadable`.
- `later` guarda só o status; o `Problem` do final não é preservado no desfecho desconhecido (a chave e o status bastam para a pessoa decidir; o texto do SERVER depois de uma tentativa ambígua não prova nada).
