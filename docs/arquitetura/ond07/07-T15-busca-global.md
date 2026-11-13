> Parte do roteiro da OND-07 ([roadmap 3.7](../../superpowers/plans/2026-10-22-roadmap-produto-completo.md)). Um arquivo por tarefa. Trilha `SRCH`. Resolve o item P-07 de [07-T13](07-T13-guardas-a11y.md) ("Não corrigidos" 1). **Contrato escrito antes do código (13/11/2026); ver "Implementação" ao fim.**

## Busca global do topo (07-T15)

Decisão do responsável: **DEC-134 (P-07)**, a busca global é implementada de verdade na v1 (ativos, organizações e usuários, via API do SERVER, com permissão e isolamento por organização, sem rótulo "em breve"), com CLI/TUI na mesma entrega (paridade, DEC-029). Autoridade única no SERVER (DEC-034): a WEB só adapta a chamada; nenhuma regra de busca, permissão ou escopo em PHP ou Vue.

### Operação

`GET /api/v1/search` (`operationId: searchGlobal`, `x-service-access: denied`: um token de conta de serviço nunca busca; a busca está fora do pino de organização do token).

| Parâmetro | Regra |
|---|---|
| `q` (obrigatório) | Cortado nas pontas e normalizado em NFC; **2 a 64 caracteres**; sem controle nem formatação invisível/direcional. `400` com `errors.q` = `required` (vazio), `too_short` (1 caractere), `too_long`, `invalid_format`. |
| `organization_id` | **Obrigatório para quem não é administrador global** (`400` `errors.organization_id=required`). Para o administrador global é opcional: ausente = a instalação inteira. Organização inexistente ou sem vínculo do chamador: `404` (a mesma resposta). Informada, **só ela** volta (organizações, ativos e usuários), também para o administrador global (coerente com a auditoria `scope=organization`). |
| `type` | `organization`, `asset` ou `user`; ausente = os três. Tipo fora da lista: `400` `invalid_value`. Tipo que o papel não pode ler, pedido de forma explícita: `403`. |
| `limit` | 1 a 50 (padrão 20). **Nunca `400`**: número fora da faixa (negativo, 0, acima de 50, acima de `u16` ou de `i64`) é ajustado a [1, 50]; o que não é número (`abc`, vazio) usa o padrão. |
| `cursor` | Opaco, do `next_cursor` anterior; inválido `400` `errors.cursor=invalid_format`, inclusive com caractere de controle (NUL entre eles) em qualquer campo da tupla. |

Resposta `200`: `{ "data": [SearchResult], "next_cursor": string|null }` (paginação por cursor, DEC-034). `SearchResult`: `type` (`organization`|`asset`|`user`), `id`, `title`, `subtitle` (nulo ou texto), `status`, `organization_id` (nulo só para usuário na busca da instalação), `organization_name` (nulo para usuário). Ordem de resposta dos erros: `401` antes de tudo (e `403 password_change_required`), `400` do corpo da consulta, `404` da organização, `403` do papel. Fora desse caminho, `503` com `code=search_timeout` e `Retry-After` quando a varredura passa de 3 s (`statement_timeout` local à transação; a espera por trava conta): é "ocupado, tente de novo", não falha do banco (`database_unavailable` segue sendo o resto).

**Ordem de validação (escolha deliberada).** O formato da consulta (`q`, `type`, `cursor`, `limit`, presença de `organization_id` para quem não é global) é validado **antes** de olhar a organização: nada disso depende de dado da organização, então o `400` de formato vem primeiro, e a ressalva de [LICOES-REVISAO](../../desenvolvimento/LICOES-REVISAO.md) 1 (404/403 antes do 400 quando a validação depende da organização) não se aplica aqui. Nada vaza: o `400` não lê a organização, e `404`/`403` só aparecem para consulta bem formada.

**Leitura sem `ETag` e sem `Idempotency-Key`**: é uma consulta de coleção, como as demais `list*` do contrato (o `ETag` é dos recursos com revisão). Sem efeito colateral além da auditoria abaixo.

### Campos pesquisáveis (lista fechada) e o que nunca entra

| Tipo | Campos casados | Título e subtítulo devolvidos |
|---|---|---|
| organização | `name` (não existe `slug` no modelo) | nome; sem subtítulo |
| ativo (só vivo: `deleted_at IS NULL`) | `hostname`, `display_name`, `management_ip`, `vendor`, `model`, nome do site, cada etiqueta (`tags`) | hostname; IP de gerenciamento |
| usuário | `username` e `display_name` | nome de exibição; login |

**Nunca** pesquisados nem devolvidos: **e-mail** do usuário (dado pessoal que só a administração global já vê na listagem de contas; a busca não vira um oráculo de e-mail), credenciais, segredos, `custom_fields`, `serial_number`, configuração e qualquer conteúdo de coleta, hash, TOTP, sessão. Mesma lista de campos que `GET .../assets?q=` já usa, mais as etiquetas.

### Casamento, normalização e ordem

- **Substring sem distinção de maiúsculas**: `position(lower(q) in lower(campo))`, não `ILIKE`. `%`, `_` e `\` no `q` são **caracteres comuns** (nada a escapar, nada a injetar; o SQL é parametrizado). **Não há `pg_trgm`** em nenhuma migração e esta tarefa não a cria: a busca é sequencial dentro do escopo (sem índice). Sem dobra de acentos (`unaccent` também não existe): "sao" não acha "São".
- Ordem total estável: **relevância** (0 = o título ou o subtítulo é igual ao termo; 1 = o título começa com o termo; 2 = contém), depois `lower(título)`, tipo, `id`. O cursor é a tupla do último item (`rank`, `lower(título)`, tipo, `id`) em hexadecimal, no padrão dos demais cursores; nenhum estado fica no SERVER.

### Permissão (o resultado só traz o que o chamador pode LER)

| Tipo | Quem lê | Como |
|---|---|---|
| organização | toda organização que o chamador já enxerga em `GET /organizations` | a RLS (`can_access_organization`): global vê todas; os demais, as organizações onde têm vínculo ativo. Com `organization_id` a consulta repete `o.id = $2`: só a pedida volta (quem tem vínculo com duas não recebe a outra) |
| ativo | `asset.read` (todo papel da organização: administrador, operador, leitor); o administrador global lê todos | `authorization::require` na organização pedida; sem `organization_id` só o administrador global, e então todas as organizações |
| usuário | administrador global (instalação inteira, ou só os membros ativos da organização pedida) e **administrador da organização** (`membership.manage`; só os **membros ativos** da sua organização) | operador e leitor **não** leem usuários: o tipo é omitido da busca sem `type`, e `403` se pedido com `type=user` (omitir não revela se o usuário existe) |

Nenhuma capacidade nova: a busca reutiliza `AssetRead` e `MembershipManage` do `catalog!` (a matriz de `role_rule` continua a única implementação). Organização suspensa: o membro recebe `403` (a mesma regra de `GET .../assets`); o administrador global continua lendo.

### Isolamento

Duas camadas, ambas necessárias: (1) a transação define o contexto de usuário, de administrador global e **de organização** (`set_organization_context`) e a **RLS FORCE** de `assets`, `users`, `memberships` e `organizations` é quem recorta as linhas (`organization_id = current_organization_id()` e vínculo ativo); (2) a consulta repete `organization_id = $org` e a pertença ao vínculo, de modo que um erro de contexto não alarga o resultado. Nenhum filtro só na aplicação: o SQL nunca vê uma organização que a RLS esconde. O administrador global é o único chamador sem recorte de organização.

### Auditoria (DEC-105)

Leitura de membro não gera evento. O administrador global **sem vínculo ativo** na organização pedida, ou sem organização (instalação inteira), gera um evento `search.performed` com `details` `{scope: "organization"|"installation", count}`. **O texto buscado nunca é gravado** (pode ser colado de um segredo); só a contagem. Tentativa negada não grava (leituras negadas não são auditadas hoje). **Deduplicação por janela**: o campo pede de novo a cada pausa da digitação, então há no máximo **1 evento por conta e escopo (organização ou instalação) a cada 60 s**; o evento leva a contagem da **primeira** busca da janela e `window_seconds: 60` (a trilha é imutável: não há como atualizar o evento com a contagem da última). A tabela é em memória, como em `agent_logs_api` (precedente: reinício esquece, e esquecer só gera um evento a mais, nunca a menos; a marca só entra depois do commit); escopo novo ou outra conta audita na hora.

### Superfícies

CLI `tarantula search --q TERMO [--organization-id ID | -o ORG] [--type asset|organization|user] [--limit N] [--all]` (mesma operação, sem regra própria, `--all` segue o cursor; `-o`/`--organization` aceita ID ou nome e vale quando `--organization-id` não veio; o padrão do perfil **não** entra, para o administrador global buscar a instalação inteira). TUI: tela "Busca" (Visão geral, segunda seção); sem o texto ela pede o filtro (`/`) em vez de chamar o SERVER, e leva a organização ativa da TUI (sem organização ativa, a instalação). WEB: `GET /search` (JSON, adaptador fino, só campos conhecidos, `Cache-Control: no-store`) e o campo do topo: ocioso, carregando, vazio, erro e "sem permissão"; resultados agrupados por tipo; `role=combobox` + `listbox`, setas, Enter, Esc, foco devolvido ao campo; rótulo "Buscar" (não "em breve").

### O que este contrato NÃO prova (a registrar na Implementação)

- **Desempenho**: a busca é uma varredura do escopo (um sem organização, do administrador global, varre todos os ativos da instalação). Nenhuma medição com milhares de ativos foi feita nesta tarefa; sem índice trigrama, a evolução é `pg_trgm` + índice (migração nova, decisão própria).
- Sem dobra de acentos, sem sinônimos, sem busca difusa; a relevância tem só 3 níveis.
- O resultado é o estado do instante de cada página (sem instantâneo entre páginas); a RLS e a permissão valem de novo a cada página.
- O E2E da WEB roda contra o SERVER falso; a busca com dado real do SERVER só foi exercitada nos testes de banco do SERVER.

### Implantação: o texto buscado fica fora dos logs de acesso

A busca é um `GET` e o termo viaja na query string (`/search?q=...`): **decisão mantida** (consulta de leitura, cacheável pelo navegador só com `no-store`, sem corpo; trocar para `POST` não foi pedido). O texto pode ter sido colado de um segredo, então a consequência é de implantação: **nenhum log de acesso na frente da WEB registra a query string**. A aplicação não grava o texto (nem a WEB nem o SERVER; a auditoria só leva a contagem). O SERVER recebe `q` pela chamada da WEB (rede interna) e não registra a URL.

- Pacote `.deb` (`packaging/deb/web/tarantula-web.nginx`) e imagem OCI (`packaging/oci/web/nginx.conf`): o `log_format` entregue registra `$uri` (caminho, **sem** query string), nunca `$request` nem `$request_uri`; no `.deb` o `access_log` usa esse formato; na OCI o acesso continua desligado (o proxy TLS na frente registra) e o formato fica pronto para quem o ligar.
- O **proxy TLS do operador** (o que fica na frente, DEC-104) também precisa disso. nginx:

```nginx
# http { ... }  texto buscado nunca vai ao log: $uri não leva a query string
log_format sem_query '$remote_addr [$time_local] "$request_method $uri" $status $body_bytes_sent';
access_log /var/log/nginx/access.log sem_query;
```

  Se o formato precisar de uma variável própria, `map $request_uri $caminho_sem_query { ~^(?<p>[^?]*) $p; default $request_uri; }` dá o caminho sem a query string. Outros proxies seguem a mesma regra: Apache `LogFormat` com `%U` (caminho) e nunca `%r` nem `%q`; HAProxy com `%HP` (caminho) em vez de `%r`/`%HU`; balanceadores em nuvem: desligar o registro da URL completa. O log de acesso do PHP-FPM, se ligado, não pode usar `%q`.
- Limites: **tempo** da varredura no SERVER, 3 s por consulta (`statement_timeout` local; 503 `search_timeout` com `Retry-After`; a WEB mostra "ocupado"); **taxa** na WEB, 30 consultas por minuto por sessão (`throttle:search`, `AppServiceProvider`; 429, mostrado como "ocupado"), além do debounce de 300 ms do campo. Valores provisórios, sem medição de carga.

## Implementação (13/11/2026)

| Camada | Arquivo | O que entrou |
|---|---|---|
| SERVER | `Tarantula-SERVER/src/search_api.rs` (+ `lib.rs`, `http.rs`, `service_routes.rs`) | a operação `searchGlobal`; uma consulta literal com `UNION ALL` das três fontes e a relevância no SQL; permissão por `authorization::require` (`AssetRead`, `MembershipManage`); nenhuma capacidade nova, nenhuma migração |
| Contrato | `protocol/admin.openapi.yaml` | `GET /search`, `SearchResult`, `SearchResultPage` (`openapi_lint.py`: 0 violações) |
| api-client | `crates/api-client/src/{api/search.rs,models.rs,operations.rs}` | `Client::search_global`, `SearchGlobalQuery`, `SearchResult` (tipo desconhecido vira `Other`) |
| CLI/TUI | `crates/cli/src/{table.rs,dispatch.rs,queries.rs,app.rs,tui/registry.rs,tui/app.rs}`, `parity.json`, `docs/arquitetura/ond06/06-T4-cli.md` (bloco gerado) | `tarantula search`; tela "Busca"; a consulta obrigatória ausente (o texto) pede o filtro em vez de chamar o SERVER |
| WEB | `SearchController.php`, `routes/web.php`, `lib/search.ts`, `Components/GlobalSearch.vue`, `AppLayout.vue`, `app.css` | adaptador fino (`GET /search`, JSON, `no-store`, só campos conhecidos); campo combobox/listbox no lugar do campo desabilitado |
| Guardas | `NoMockDataTest.php`, `tests/e2e/support/guard.ts`, `no-placeholders.spec.ts` | a exceção do "Buscar (em breve)" saiu; `KNOWN_DEBT` ficou vazia (o mecanismo e o seu teste permanecem) |
| Testes | `tests/search_api.rs` (banco real; 13 após a revisão do Sênior, saída de `verificar.py` em 13/11/2026), `api-client/tests/search.rs`, `cli/tests/search.rs`, teste da TUI, `SearchControllerTest.php`, `tests/js/search.test.mjs`, `tests/e2e/busca-global.spec.ts` (9, com axe claro/escuro) | saídas no relatório da trilha |

### Decisões do desenho (revisáveis, sem pergunta ao responsável)

1. **Organização obrigatória para quem não é administrador global.** O contexto de organização da RLS é um só por transação; buscar em várias organizações do mesmo membro exigiria um laço de contextos e um cursor entre organizações. A WEB sempre tem uma organização ativa para quem não é global; a CLI/TUI a recebem por `--organization-id`/`-o` e pela organização ativa.
2. **Lista plana por relevância, agrupada no cliente.** Mantém `data` + `next_cursor` (DEC-034), o `--all` da CLI e a lista paginada da TUI sem código novo. A WEB pede 20 linhas e agrupa por tipo; se há mais, diz "refine o termo" (não pagina).
3. **Usuário só para quem administra** (global ou administrador da organização, `membership.manage`); operador e leitor não recebem o tipo (sem `type`) ou recebem `403` (com `type=user`).

### Provado, e como

- Isolamento (banco real, runtime sem bypass, `REQUIRE_DB`): membro da organização A acha os ativos, a organização e os usuários de A e nunca os de B (controle positivo no mesmo cenário: o administrador de B vê B e nada de A); a organização de outro é `404`, igual à inexistente; leitor e operador não leem usuários (e o controle: o mesmo chamador acha ativos); o administrador global lê tudo, é auditado sem o texto e, com vínculo, não é auditado; ativo apagado, e-mail, `serial_number` e `custom_fields` nunca casam; `%`/`_` são literais; a ordem por relevância e o cursor reproduzem a lista sem repetir nem pular.
- Mutações do SERVER (8, `search_api.rs` restaurado e conferido por hash), todas **mortas**: M1 sem o filtro de organização no SQL (morta só pelo teste do administrador global: para o membro a RLS cobre sozinha, camada redundante deliberada); M2 contexto global na consulta, com os filtros (morta pelo teste do membro: a organização B aparece); M3 M1+M2 (5 testes); M4 usuários para qualquer papel; M5 sem auditoria do global; M6 ativo apagado entra; M7 texto buscado na auditoria; M8 e-mail pesquisável. Cada uma acusada por teste com controle positivo no mesmo cenário.

### Não provado / dívidas

- Desempenho com milhares de ativos (varredura sem índice; sem medição). Evolução: `pg_trgm` com índice, em migração própria (faixa 0530–0531 livre; nenhuma usada).
- A WEB só foi exercitada com o SERVER falso; a busca com SERVER real ficou nos testes de banco (HTTP) e no `live.rs` do api-client (administrador global).
- Comparação visual com o mockup (`tests/visual`, `tests/geometry`) **não executada** (exige o laboratório). O campo é o do mockup (mesmas classes); o que é novo é o painel de resultados (tokens do sino) e o invólucro `.search-box` (sem efeito de layout previsto, não medido contra o mockup).
- A ação `search.performed` (DEC-105) deve entrar na lista de leituras auditadas de `CONTRATO-OND-01.md` (arquivo do Gerente).

## Revisão do Sênior (13/11/2026): aprovado com ressalvas, todas tratadas

| # | Gravidade | Achado | Status | Prova |
|---|---|---|---|---|
| 1 | média | Sem `statement_timeout` nem limite de taxa; o estado `busy` da WEB nunca ocorria | **Corrigido** | SERVER: `SET LOCAL statement_timeout` (3 s, `AppState::with_search_timeout_ms` para os testes), 503 `search_timeout` + `Retry-After`; `a_search_that_runs_too_long_answers_503_and_a_free_one_is_served` (a consulta espera uma trava de `sites` mantida pelo teste; controle: sem a trava responde 200). WEB: `throttle:search` 30/min por sessão e 503+`Retry-After` vira `busy`; `SearchControllerTest` (31ª chamada = 429 sem chegar ao SERVER, outra sessão tem cota própria; 503 com e sem `Retry-After`) e E2E `ocupada` |
| 2 | média | O termo viaja na URL (logs de acesso) | **Documentado e entregue** (POST não adotado) | seção Implantação acima; `log_format` sem query string em `packaging/oci/web/nginx.conf` e `packaging/deb/web/tarantula-web.nginx` (alteração do PKG, só esta). Sem teste automatizado de nginx: `nginx -t` (1.30.0 do Laragon) só aceitou as diretivas `log_format`/`map` num `nginx.conf` mínimo de ensaio; os arquivos do pacote não foram carregados no nginx e nenhum log real foi gerado |
| 3 | baixa | Auditoria a cada busca do global sem vínculo | **Corrigido** (deduplicação por janela de 60 s, conta + escopo) | `the_audit_of_the_unlinked_global_administrator_is_one_event_per_scope_in_the_window` e o unitário da janela (`search_api::tests`) |
| 4 | baixa | O ramo de organizações não filtrava por `$2` | **Corrigido** (`o.id = $2` quando informado, para membro e para global) | `the_organization_branch_answers_only_the_one_asked_for` (usuário em A e B; global com e sem organização) |
| 5 | baixa | Cursor com `\u0000`/controle dava 503 | **Corrigido** (`decode_cursor` rejeita controle em chave e id: `400`) | `a_cursor_with_control_characters_is_a_400_not_a_503` (NUL, `\u001f`, DEL; controle: cursor limpo, 200) |
| 6 | baixa | `limit` fora de `u16`/negativo/não numérico dava 400 | **Corrigido** (texto no parâmetro; ajuste a [1, 50]; não numérico = padrão) | `a_limit_out_of_range_is_adjusted_never_refused` e unitário `page_limit` |
| 7 | baixa | Ordem de validação | **Documentada** (400 de formato antes do 404/403; código inalterado) | parágrafo "Ordem de validação" na seção Operação |
| 8 | baixa, a11y | `aria-controls` apontava para id ausente fora do estado `ready` | **Corrigido** (`aria-controls` só com o painel expandido) | E2E `aria-controls só aponta para a lista quando ela existe` (ocioso, aberto, fechado com Esc, vazio) |

Mutações e saídas dos comandos: no relatório da trilha `SRCH2`. Decisão que fica registrada: a deduplicação da auditoria é em memória (como `agent_logs_api`); uma instalação com várias instâncias do SERVER audita uma vez por instância e janela.
