> Parte do [CONTRATO-CLI](../CONTRATO-CLI.md) (índice, matriz de permissões, regras transversais, arquivos compartilhados e perguntas abertas). Um arquivo por tarefa: trilhas paralelas editam arquivos diferentes. **Rascunho (06-T1); nada implementado. Revisão do Sênior sim (credencial, TLS, parser de resposta): ainda não feita.**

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
