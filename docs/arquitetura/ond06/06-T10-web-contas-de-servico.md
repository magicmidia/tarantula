> Parte do [CONTRATO-CLI](../CONTRATO-CLI.md) (índice, matriz de permissões, regras transversais, arquivos compartilhados e perguntas abertas). Um arquivo por tarefa: trilhas paralelas editam arquivos diferentes. **Contrato (06-T1); implementado em 06-T10 (ver "Implementação" no fim). Revisão do Sênior não obrigatória (mas o fluxo do segredo de uma vez deve ser conferido contra o precedente `AgentEnrollmentController`).**

## WEB: Contas de serviço (06-T10)

Fontes: roadmap 3.6 ("Telas WEB. Contas de serviço (em Usuários)"; 06-T10: token exibido uma vez), [06-T2](06-T2-contas-de-servico.md) (API e regras), `Tarantula-WEB/app/Http/Controllers/AgentEnrollmentController.php` e `tests/Feature/AgentEnrollmentTest.php` (**o precedente** de segredo mostrado uma vez: guarda cifrada em sessão com `Crypt`, `Inertia::flash`, replay não reapresenta), `config/inertia.php` (DEC-104: histórico cifrado em produção, `Inertia::clearHistory()`), `resources/js/Components/AppLayout.vue` e `SettingsLayout.vue` (menu e seções, lidos em 11/11/2026), skills `fidelidade-visual`, `impeccable` e `design-taste-frontend`, [OND-04 T13](../ond04/04-T13-web-conformidade.md)/[T14](../ond04/04-T14-web-alertas-notificacoes.md) (molde de uma tela WEB: regras de fronteira, estados, matriz). Arquivos do dono (T10): `Tarantula-WEB/resources/js/Pages/ServiceAccounts/Index.vue` (e componentes só dela), `app/Http/Controllers/ServiceAccountController.php`, `tests/Feature/ServiceAccountTest.php`, contrato Vue do tipo `AccessVueContractTest`. **Compartilhados (Integrador):** `routes/web.php`, `app/Services/ServerApi.php`, `resources/js/Components/SettingsLayout.vue`. Dependências: nenhuma nova (PHP/Vue/FlyonUI existentes). Depende da API de T2 (sem rota inventada: enquanto a rota não existir a tela **não** é entregue com dado simulado; o teste de contrato usa `ServerApi` falso com valores sentinela, [roadmap 5.2](../../superpowers/plans/2026-10-22-roadmap-produto-completo.md)).

### Regras de fronteira (PHP só adapta)

1. **O SERVER decide** papel, escopo, elegibilidade, validade, limites, TOTP e estado; a WEB só **esconde o que o SERVER já negaria** (a lista de escopos oferecidos vem do `GET /roles`, campo `service_eligible`, [T2](06-T2-contas-de-servico.md): **nenhuma lista de capacidade em PHP ou Vue**) e **mostra o `403`/`422`/`409` quando ele vier**.
2. **O valor do token é o segredo mais sensível que a WEB toca.** Segue o precedente do enrollment: a resposta `201` com `token` é **cifrada com `Crypt` e guardada na sessão** (`issuedServiceToken`), puxada **uma única vez** (`pull`) e entregue como `Inertia::flash` (não vira *prop* de página, não entra no histórico do navegador); recarregar a página, voltar no histórico ou reabrir **não** o mostra de novo. Replay (`token: null`, `200`) mostra "o valor não pode ser exibido de novo; revogue e emita outro".
3. **Nada do segredo em lugar durável:** não vai a log (`Log`, exceções, `report()`), não vai ao banco da WEB, não vai a URL nem a `Location`, não fica em `props` compartilhadas, não fica em `localStorage`/`sessionStorage`/`history.state`; em produção o histórico é cifrado e o logout o descarta (DEC-104); a resposta de emissão sai com `Cache-Control: no-store` e a página que o exibe também. O TOTP digitado vai só ao SERVER, **uma vez**, e não é guardado.
4. **Idempotência:** a WEB repassa `Idempotency-Key` por submissão (como nas demais telas); duplo clique não emite dois tokens.
5. **Operar com o Administrador:** a sessão da WEB é a do operador humano (`server_token` do lado do servidor, DEC-034): o navegador nunca recebe um token de serviço **a não ser** o exibido uma vez; **a WEB não usa token de serviço** para falar com o SERVER nem aceita um colado em campo de login.

### Tela (Configurações > Contas de serviço; lugar pendente da [Pergunta 9](../CONTRATO-CLI.md#perguntas-abertas))

A rota é por organização (`/organizations/{organizationId}/service-accounts`, nome `organizations.service-accounts.*`), na seção **Contas de serviço** de `SettingsLayout` (o roadmap diz "em Usuários", mas "Usuários" só existe para o Administrador global e contas são geridas pelo Administrador da **organização**). **Mudança visual dependente de aprovação do responsável**: a tela usa **somente** componentes existentes (`ModalDialog`, `FieldError`, `StatusPill`, o `SecretFields` de `Pages/Credentials`, tabela e cabeçalho de seção já usados em Credenciais/Agentes), sem linguagem visual nova; a fidelidade se compara com as telas vizinhas aprovadas (não há mockup desta tela: `fidelidade-visual` exige comparação renderizada com essas, **não afirmar fidelidade sem ela**).

- **Lista** (cursor, `q`, filtro por estado): nome, papel, escopos (resumo + contagem), **estado com rótulo textual** (`Ativa`, `Sem dono ativo` [dormente], `Revogada`; nunca só cor), dono (login), tokens ativos, validade mais próxima, última utilização.
- **Criar conta** (diálogo): nome, descrição, papel (`Leitor`/`Operador`), escopos (caixas de seleção a partir de `service_eligible`, agrupadas por leitura/operador; os que dependem de grant mostram "exige permissão concedida a você"); erros por campo do `errors` do SERVER; `422 scope_exceeds_owner`/`scope_exceeds_role` com a explicação do SERVER.
- **Detalhe** (lateral ou página): metadados, **tokens** (dica `…ab12`, rótulo, estado `Ativo`/`Expirado`/`Revogado`, criado, expira, último uso), ações: **Emitir token** (diálogo: rótulo, validade em dias dentro do máximo, **TOTP**), **Revogar token**, **Reduzir escopos** (só encolhe; aviso), **Adotar** (TOTP; revoga todos os tokens, com texto claro do efeito), **Revogar conta** (confirmação contextual com o nome da conta; efeito imediato).
- **Diálogo de segredo:** título "Copie o token agora", o valor em campo somente leitura, aviso "não será exibido de novo", botão **Copiar** (área de transferência pelo navegador, sem rotina própria de rede), e ao fechar o valor **some** da página (limpa o estado do componente); a documentação curta ao lado: como usar com a CLI (`tarantula token store` / `--token-file`; **nunca** em argumento de linha de comando).
- **Estados obrigatórios:** carregando; vazio ("Nenhuma conta de serviço. Crie uma para automação, como a CLI sem terminal." com a ação disponível para quem pode; leitor/operador veem a explicação do papel, não a ausência de funcionalidade); erro do SERVER (Problem Details) com o código e a ação; `403` (sem permissão); organização suspensa (leitura permitida onde o SERVER permite; ações negadas); limite atingido (`409 service_account_limit_reached`/`token_limit_reached` com o `limit`); TOTP bloqueado (`429 reauthentication_locked` com `Retry-After`); `412` ("alterada por outra pessoa; recarregar").
- **Acessibilidade e teclado:** rótulos, foco no diálogo, `aria-live` para o resultado, estado por texto + cor, contraste e zoom conforme os gates da WEB (DEC-100); sem `Em breve`.

### Matriz (T-04) — o que a tela mostra por papel (a decisão é do SERVER)

| Papel | Vê a seção | Lista | Cria/emite/adota/revoga |
|---|---|---|---|
| Administrador global | sim | sim (leitura sem vínculo é auditada, DEC-105) | revogar sim; criar/emitir/adotar **só com vínculo** na organização (senão o SERVER devolve `403 membership_required` e a tela o mostra) |
| Administrador da organização | sim | sim | sim |
| Operador / Leitor | **não** aparece no menu (e a rota responde `403` do SERVER) | — | — |

### Provas exigidas

- **PHP (`ServiceAccountTest.php`), com `ServerApi` falso e valores sentinela** (todo número/nome renderizado vem da API; nada do mockup): o controlador **repassa** `Idempotency-Key`, `If-Match` e o corpo; **não** contém lista de capacidades nem regra de elegibilidade (o teste varre `app/`, `resources/js/Pages/ServiceAccounts`, `lang` por nomes de capacidade); `403`/`409`/`422`/`429` do SERVER chegam à tela sem reinterpretação.
- **Token exibido uma vez** (o ponto de roadmap 06-T10): primeira emissão ⇒ `issuedServiceToken` na sessão **cifrado** (≠ texto claro; `Crypt::decryptString` devolve o valor) e `Inertia::flash` entrega o valor; **segunda leitura** da mesma página **não** o traz; replay `null` **não** o reapresenta; o valor **não** aparece em: props, JSON de página, log da aplicação (captura de `Log`), cabeçalho `Location`, resposta de lista, HTML renderizado após o fluxo, nem no banco/sessão em texto claro (varredura com o segredo **plantado**; **controle positivo:** a mesma varredura acha o segredo no instante do `flash`).
- **TOTP:** o código digitado vai ao SERVER na requisição e **não** é guardado (sessão, log, flash); `429 reauthentication_locked` mostra `Retry-After`.
- **Fronteira de papel:** Operador e Leitor recebem do SERVER `403`; o menu não mostra a seção; Administrador da organização vê tudo; global sem vínculo vê a lista e não consegue emitir (a mensagem é a do SERVER).
- **Vue:** `npm.cmd run typecheck` e `npm.cmd run build` sem erro; contrato Vue (como `AccessVueContractTest`): o diálogo de segredo limpa o valor ao fechar, nenhum campo guarda o token em `localStorage`/`sessionStorage`/`history.state`; testes de tela da WEB seguem `php artisan test` e `vendor/bin/pint --test` (comandos de `CLAUDE.md`).
- **Fidelidade:** captura renderizada comparada com as telas vizinhas aprovadas (Credenciais e Agentes) em tema claro/escuro, 1280 e 375 px, e relatório de gates visuais no padrão da WEB; **sem** essa comparação não se afirma fidelidade (AGENTS).
- **Mutações provadas (até 6):** (M1) guardar o token em texto claro na sessão; (M2) reapresentar o token no replay; (M3) escrever o token em log; (M4) listar capacidades em PHP; (M5) esquecer `Idempotency-Key`; (M6) manter o token em `props`.

### Dívidas e riscos

- **Lugar do menu** depende da Pergunta 9; se o responsável preferir "Usuários", a mudança é de rota e de `AppLayout.vue` (compartilhado), sem tocar a regra.
- **Reexibir** é impossível por desenho: perder o valor exige revogar e emitir outro (pode surpreender quem espera "copiar de novo"); o texto da tela diz isso claramente.
- O cabeçalho `Cache-Control: no-store` da página que exibe o segredo vem do Laravel; conferir também atrás do proxy de produção (OND-07).
- Operador e Leitor não veem a seção; a **gestão de token por quem não é Administrador** está fora (Pergunta 7).

## Implementação (06-T10): o que entrou, provado, não provado, dívidas

Estado: **WEB implementada e testada com `ServerApi` falso; revisão do Sênior não obrigatória (pedida ao Gerente a conferência do fluxo do segredo contra `AgentEnrollmentController`).** Sem migração, sem Rust, sem dependência nova. Fonte dos números: os comandos citados, em 12/11/2026.

### O que entrou

| Arquivo | Conteúdo |
|---|---|
| `Tarantula-WEB/app/Http/Controllers/ServiceAccountController.php` | `index` (lista com cursor/`q`/estado, detalhe por `?account=`, catálogo `GET /roles`), `store`, `update` (só reduz escopos), `destroy` (conta), `adopt`, `issueToken`, `revokeToken` (7 rotas, 6 mutações). `relay()` repassa `Idempotency-Key`, `If-Match` e corpo; `problem()` traduz o `code` do SERVER (com `limit` e `Retry-After` quando ele os envia). Só entram na tela os campos que o OpenAPI lista (um `token` indevido em lista nunca chega ao navegador). |
| `Tarantula-WEB/routes/web.php` | bloco próprio no fim: 7 rotas `organizations.service-accounts.*`; a de leitura leva `cache.headers:no_store;private`. |
| `resources/js/Pages/ServiceAccounts/{Index,Detail,CreateDialog,ActionDialog,SecretDialog}.vue`, `resources/js/lib/serviceAccounts.ts` | lista (estado em texto + cor), detalhe com tokens (só metadados), criar, emitir, reduzir, adotar, revogar conta, revogar token, diálogo "Copie o token agora". Só componentes e classes CSS existentes (`ModalDialog`, `StatusPill`, `FieldError`, `grant-grid`, `w2-dl`, `enrollment-secret`, `rule-check`…): **nenhum CSS novo**. |
| `resources/js/Components/SettingsLayout.vue`, `AppLayout.vue` | item "Contas de serviço" na navegação de Configurações; `AppLayout` ganhou o caminho nas duas expressões regulares (seção ativa e troca de organização). |
| `tests/Feature/ServiceAccountTest.php`, `ServiceAccountVueContractTest.php` | 23 + 6 testes. |

### Decisões e desvios a confirmar pelo Gerente

1. **O item de menu aparece para todos os papéis com organização ativa.** O papel local do usuário não chega à WEB (`AppLayout`: "o papel por organização ainda não chega à WEB") e a WEB não deve inventar regra. Operador e Leitor abrem a tela e veem "Sem permissão" (estado `forbidden` vindo do `403` do SERVER, nunca uma lista vazia). A matriz da T10 diz "não aparece no menu": para cumprir, o SERVER precisaria expor o papel local (por exemplo em `GET /organizations`); pergunta aberta.
2. **Detalhe na mesma página** (`?account=ID`), sem página nova. Tokens: só os 50 mais recentes (aviso se há mais).
3. **A lista não mostra "validade mais próxima" nem "última utilização"**: o `listServiceAccounts` não as traz e buscá-las seria uma chamada por conta; ficam no detalhe, por token.
4. **Validade em dias inteiros (mínimo 1)**; vazio deixa o padrão ao SERVER (nenhum número do SERVER é copiado para a WEB). O SERVER aceita desde 1 h; a tela não oferece menos de 1 dia.
5. **Revogar conta/token não levam `Idempotency-Key`** (o OpenAPI os declara idempotentes por natureza); levam `If-Match` quando o contrato pede (conta).
6. **Fechar o diálogo do segredo sem ter copiado pede confirmação** (`window.confirm`, como a revogação de grant): Esc ou clique no fundo perderiam o único exemplar.
7. **`AppLayout.vue` foi tocado** (duas expressões regulares), embora o brief liste só `routes/web.php`, `ServerApi.php` e `SettingsLayout.vue`; sem isso "Configurações" não ficava destacada nem a troca de organização mantinha a seção. `ServerApi.php` não precisou de mudança.

### Provado (executado)

- `php vendor/bin/phpunit tests/Feature/ServiceAccountTest.php tests/Feature/ServiceAccountVueContractTest.php`: `OK (29 tests)`. Suíte inteira da WEB: `php vendor/bin/phpunit`: `OK (1191 tests, 12034 assertions)`. `vendor/bin/pint --test`: `passed`. `npm.cmd run typecheck`: sem erro. `npm.cmd run build`: ok.
- **Token uma vez** (varredura com o segredo plantado e controle positivo): a emissão deixa na sessão só o valor cifrado (`Crypt` o decifra, diferente do texto claro); a leitura seguinte o entrega como flash (e o HTML dessa resposta o contém: controle positivo); a segunda leitura não o traz (props, flash, HTML, sessão, log, `Location`); replay `200` com `token: null` não o reapresenta; um `200` que traga valor é recusado (falha fechada); `201` com valor fora da forma `tsa_` + 64 hex não é guardado nem ecoado. A página de leitura sai com `Cache-Control: no-store`. O controlador não usa `Log`, `report`, `DB`, `Storage` nem `cookie`.
- **TOTP:** vai ao SERVER na requisição, nunca fica na sessão nem em log, não entra na chave de idempotência; `403 reauthentication_failed` e `429 reauthentication_locked` (com `Retry-After`, em segundos ou minutos) chegam ao campo do código; o código é esvaziado ao fim de cada envio (conferido no navegador).
- **Fronteira:** `403`, `409` (`limit`), `412/428`, `422` e `429` chegam à tela traduzidos por `code`, sem regra duplicada; o teste varre PHP, Vue e `lang` por 19 nomes de capacidade (nenhum); a escolha de escopos vem de `service_eligible` do `GET /roles`.
- **Navegador (SERVER falso local em loopback, valores sentinela, `APP_ENV=local`):** a tela renderiza em ~800 px e 375 px (sem rolagem horizontal da página depois de corrigir a barra de ações), os diálogos abrem, a emissão mostra o valor, e depois de fechar ele não está no DOM, no `history.state`, em `localStorage`/`sessionStorage` nem na URL; recarregar não o mostra; sem erro de console (nenhuma violação de CSP vista).
- **Mutações (8 + 1 reescrita):** M1 token em claro na sessão, M3 token em log, M4 lista de capacidades em PHP, M5 sem `Idempotency-Key`, M6 token em props, M7 sem `no-store`: **mortas** (testes de `ServiceAccountTest`). M2 (aceitar valor fora do `201`): a primeira forma (`status !== 201 && token === null`) era equivalente; reescrita como "trata qualquer resposta com valor como emissão", virou teste novo e **morreu**. **M8 sobreviveu** (`get` no lugar de `pull`): redundância deliberada, o framework já descarta o dado de flash na requisição seguinte; `pull` é a segunda camada. Cada arquivo restaurado e conferido por SHA-256.

### Não provado e dívidas

- **Fidelidade visual NÃO comparada** com as telas vizinhas aprovadas (Credenciais, Agentes) por captura lado a lado em claro/escuro, 1280 e 375 px: o `docs/desenvolvimento/lab-visual/` exige o SERVER real, banco e Podman (não usados). Só olhei a tela renderizada (tema claro, ~800 e 375 px) com um SERVER falso; tema escuro e 1280 px não foram capturados, e nenhum relatório de gates visuais foi gerado.
- **Não rodado contra o SERVER real** (a API é a do OpenAPI da T2 lida no repositório, não executada). `php artisan test` mostra "warnings" de `file_get_contents` mesmo nos testes antigos (caminho com acento no Windows); o resultado acima é de `php vendor/bin/phpunit`.
- Produção: `Cache-Control: no-store` conferido só no Laravel (não atrás do proxy, OND-07); histórico cifrado em produção não foi exercitado (APP_ENV=local); o flash não ir ao histórico é o comportamento do Inertia 3 já usado pelo precedente, não provado de novo aqui.
- Faltam: paginação de tokens, renomear conta/descrição (a API permite; fora do pedido).
- Para o ambiente de verificação do worktree: `vendor` (46 MB) e `node_modules` (115 MB) foram **copiados** da árvore principal (junction faria o Composer carregar `App\` do outro checkout), e `npm run build` gerou `public/build` (ignorado pelo controle de versão).
