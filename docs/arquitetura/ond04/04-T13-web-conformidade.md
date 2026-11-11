> Parte do [CONTRATO-OND-04](../CONTRATO-OND-04.md) (índice, matriz de permissões, regras transversais e perguntas abertas). Um arquivo por tarefa: trilhas paralelas editam arquivos diferentes. **Rascunho (04-T1).**

## WEB: Conformidade (04-T13)

Fontes: roadmap 3.4 (telas), mockup `docs/referencias/mockups/Tarantula App.dc.html` (item de menu "Conformidade" com selo de percentual; lista de políticas; assistente "Nova política de configuração" em 3 etapas — nome/fabricante/descrição/modo/frequência/severidade, escopo por tags/sites/modelos com "N dispositivos no escopo", regras e simulação; aba "Conformidade" do dispositivo; cartões "Conformidade por site" e "Divergências recentes" da Visão geral), [04-T2](04-T2-politicas.md)…[04-T5](04-T5-mudancas.md) (API), 03-T20 (molde das abas), skills `fidelidade-visual`, `impeccable`, `design-taste-frontend`. Esta tarefa lê o mockup **por inteiro** antes de implementar e registra no arquivo onde a v1 se afasta dele (a redação deste rascunho conferiu só as telas citadas).

Código (dono WEB; arquivos compartilhados — `routes/web.php`, `app/Services/ServerApi.php`, `AppLayout.vue`, `SettingsLayout.vue` — têm o Integrador como único escritor): `Pages/Compliance/**` (Index, Show, Wizard), `Controllers/Compliance*.php`, `app/Support/CompliancePanels.php`, aba **Conformidade** em `Pages/Assets/Show.vue`, cartões em `Pages/Overview`, `lib/policyDocument.ts`, `lib/changePreview.ts`; testes `tests/Feature/Compliance*Test.php`, `tests/js/compliance.test.mjs`.

### Regras de fronteira (PHP só adapta)

- **Nenhuma regra canônica na WEB:** a WEB não avalia política, não calcula conformidade, não decide capacidade, TOTP, estado de mudança nem expiração. Mostra e envia o que o SERVER devolve; a decisão final é `403/409/412/422` do SERVER. A UI **esconde** botões que a capacidade (vinda do SERVER, catálogo de papéis) já negaria, e a URL forçada por quem não pode volta `403` sem texto.
- Documento de política: o formulário monta o JSON `tarantula.policy/v1` e o envia; a validação autoritativa é do SERVER (a tela só repete limites óbvios de tamanho para feedback, sem duplicar regras).
- TOTP é digitado na confirmação e vai **só** no corpo do `POST …/confirm`; não é gravado em sessão, URL, *log* nem `localStorage`.

### Telas

| Tela | Dados (SERVER) | Comportamento e estados |
|---|---|---|
| **Conformidade** (lista) | `GET policies`, `GET compliance/summary` | cartões como o mockup (nome, versão, nº de regras, nº de ativos, percentual `compliant/(compliant+violation)` **com `insufficient_data` mostrado à parte**, modo em texto, autor, tempo relativo); filtros; "Nova política" só para `policy.manage`; selo do menu usa o mesmo resumo |
| **Política** (detalhe) | `GET policies/{p}`, `…/results`, `…/revisions`, `…/exceptions` | abas **Regras** (com severidade e contagem), **Resultados** (por regra/ativo, cursor), **Exceções** (motivo, validade, revogar), **Versões** (histórico, diff de duas revisões, **"Restaurar esta versão"** = cria rascunho, não publica), **Escopo**; botões "Editar rascunho", "Simular", "Publicar vN+1", "Duplicar", "Retirar" (confirmações; retirada diz que é definitiva) |
| **Assistente de 3 etapas** | `PUT/POST …/draft`, `simulate`, `import-reference`, `from-diff` | (1) identidade, modo, frequência, severidade; (2) escopo com contagem do SERVER (a tela **não** resolve escopo); (3) regras: lista editável por tipo (`lines`, `block`, `count`, `fact`), "Importar de referência" e "Gerar a partir das diferenças" (candidatos **desmarcados**, `skipped_sensitive` explicado), "Simular" com contagens por `outcome` e afetados paginados, só então "Publicar". Rascunho salvo a cada etapa (`If-Match`); `412` ⇒ aviso de edição concorrente, sem sobrescrever |
| **Aba Conformidade do dispositivo** | `GET assets/{a}/compliance` | por política/regra: resultado, severidade, evidência **sanitizada** (linhas com número), motivo de `insufficient_data`; mutações abaixo |
| **Visão geral** | `compliance/summary`, `compliance/changes` | "Conformidade por site" e "Divergências recentes" com dados reais; sem dado ⇒ estado explícito, nunca zero fictício |

### Corrigir (preview → confirmar), no dispositivo e na política

"Corrigir agora" (uma regra) e "Corrigir tudo" (todas as violações **corrigíveis daquele ativo**, até 20 passos; Pergunta 13) só aparecem para quem tem `change.apply` segundo o SERVER. Fluxo **sempre** em dois passos:
1. `POST changes/preview`: o painel mostra comandos renderizados (somente leitura), pré-condições (`met/unmet`), diff esperado rotulado "previsto", transporte, "fora da janela" se vier, e o `expires_at`; `blocked` mostra os códigos e **não** oferece confirmar.
2. Confirmação contextual: motivo (obrigatório), caixa de ciência do impacto, `allow_offline` só se o SERVER o oferece, e **TOTP** se `totp_required`. `POST changes` + `POST changes/{id}/confirm`; `409 preview_stale` ⇒ "o estado mudou, gere nova prévia" (nunca reenvia sozinho); `403 reauthentication_failed` ⇒ mensagem sem revelar nada; `409 asset_busy` ⇒ explica a trava.
Depois, a tela acompanha a mudança com *polling* de 3 s (só com a aba visível, para ao chegar a estado terminal ou `uncertain`): estados `requested`…`completed`/`failed`/`uncertain`/`cancelled` em texto, com `partial`/`uncertain` em destaque e um link para `resolve` (só `change.manage`, TOTP) — **nunca** "sucesso" antes de `completed` e nunca "tentar de novo" para `uncertain`. Mudança `prepared` com `cancel_requested_at` aparece como "cancelamento solicitado, aguardando confirmação do AGENT" (não como `cancelled`); `uncertain` pode mudar sozinha por relatório tardio do AGENT (a tela só repete o que o SERVER devolve). A API de liberar bloqueio de ciclo (T5, `automation.manage`) **não** tem tela no mockup aprovado: fica fora desta tarefa e vira pergunta de design visual ao Gerente, sem inventar tela.

### Estados obrigatórios (todas as telas)

`forbidden`, `not_found`, `unavailable` (SERVER fora ou forma inesperada), `invalid` (`400/422` com os campos), `busy` (`429`, `Retry-After`), `conflict` (`409/412`), `empty` com a causa (nenhuma política; política sem ativos no escopo; sem versão coletada ⇒ "aguardando a primeira coleta"), `loading`. 401 derruba a sessão como nas demais telas. Resposta do SERVER fora da forma esperada vira `unavailable`, nunca vazio.

### Conteúdo de equipamento é dado

Linhas de evidência, comandos e nomes vêm como string e são desenhados **só por interpolação** (nunca `v-html`), com limite de renderização e "mostrar mais"; trechos redigidos marcados; ids e rótulos de ativos em texto.

### Fidelidade visual e acessibilidade

Marca, fontes, tokens, espaçamento e responsividade do mockup aprovado (sem copiar `support.js`/runtime React-Babel; FlyonUI/Tailwind; sem biblioteca nova). Gate `fidelidade-visual`: captura do mockup × captura renderizada de lista, detalhe, assistente (3 etapas) e aba do dispositivo, em largura de desktop, 800 px e móvel, tema claro e escuro; divergências deliberadas registradas. Rótulos, `role`, foco e teclado no assistente e nos diálogos; a severidade nunca depende só de cor.

### Matriz (T-04) — o que a tela mostra por papel (a decisão é do SERVER)

| Elemento | Admin. global | Admin. org. | Operador | Leitor |
|---|---|---|---|---|
| Ver política, resultados, evidência sanitizada | sim | sim | sim | sim |
| Criar/editar/publicar/retirar, exceções, simular, importar | sim | sim | não | não |
| "Corrigir" (prévia/confirmar) | só com grant | só com grant | só com grant | não |
| Resolver `uncertain`, cancelar alheia | sim | sim | não | não |

### Provas exigidas

`tests/Feature/Compliance*Test.php` (com SERVER simulado por `Http::fake`): cada estado acima; corpo/cabeçalhos corretos (`Idempotency-Key`, `If-Match`, TOTP só no `confirm`, nunca em URL); botões escondidos por capacidade (e nunca visíveis ao leitor); URL forçada `403`; `412`, `409 preview_stale`, `asset_busy`; `insufficient_data` não somado a conformes; evidência escapada (HTML plantado vira texto). `tests/js`: `policyDocument`, `changePreview`, mapeamento de erros (código desconhecido nunca some). **Mutações** (≥ 6): botão sem checar capacidade; TOTP na URL; confirmar sem prévia; percentual somando `insufficient_data`; `v-html` na evidência; *polling* que continua após terminal. Verificação visual no Browser embutido contra SERVER sintético em loopback, sem declarar fidelidade pixel a pixel sem o harness `tests/visual`; `vue-tsc`, `npm.cmd run build`, `pint --test`.

### Dívidas previstas

Componentes Vue não rodam em teste (sem `@vue/test-utils`/jsdom no projeto, como em 03-T20); catálogo de papéis para esconder botões vem de `GET /roles` (confirmar que traz as capacidades novas); Pergunta 13 (corrigir tudo entre ativos) fora da v1.

## Implementação, provado/não provado/dívidas (WEB-T13, 2026-11-11)

Rascunho acima = contrato; esta seção registra o que entrou. Estado: código e testes integrados no worktree da trilha; commit local, sem push.

### O que entrou (`Tarantula-WEB`)

| Área | Arquivos |
|---|---|
| Rotas | `routes/web.php` (bloco 04-T13 no fim): páginas `compliance`, `compliance/changes`, `compliance/policies/{id}` e ~30 rotas JSON sob `compliance/api/*` |
| PHP | `Http/Controllers/ComplianceController.php` (páginas), `ComplianceApiController.php` (operações JSON), `Concerns/RelaysCompliance.php` (repasse + estados), `Support/ComplianceShapes.php` (forma esperada; fora dela = indisponível), `Support/CompliancePanels.php` (leituras, dicas de capacidade, aba do ativo) |
| Telas | `Pages/Compliance/{Index,Show,Changes}.vue`, `Components/Assets/AssetComplianceTab.vue`, cartões da Visão geral (`Components/Compliance/OverviewCompliance.vue`, trocando os dois placeholders "Em breve") |
| Componentes | `Components/Compliance/{PolicyWizard,SimulationPanel,CandidatePicker,ChangeFlow,ChangeTracker,EvidenceView}.vue` |
| Libs | `lib/{compliance,policyDocument,changePreview,json}.ts`; CSS `css/w13-compliance.css` (só tokens existentes) |
| Edições em arquivos compartilhados (aditivas) | `AppLayout.vue` (item Conformidade ativo + seção na troca de organização), `Assets/Show.vue` + `lib/configView.ts` (aba Conformidade), `AssetController`/`AssetConfigPanels` (leitura e whitelist da aba), `Overview/Index.vue` (2 cartões), `app.css` (import) |
| Testes | `tests/Feature/ComplianceScreenTest.php` (28), `ComplianceVueContractTest.php` (6), `tests/js/compliance.test.mjs` |

Decisões de desenho dentro do contrato: **todas as mutações são JSON** (`fetch` + CSRF do cookie XSRF, `Idempotency-Key` derivada do conteúdo) e a página recarrega do SERVER depois do sucesso; o PHP responde `{ok,state,status,code,errors,...}` com o **status HTTP real** do SERVER nas recusas (a URL forçada de quem não pode volta `403` sem texto do SERVER); falha de transporte/5xx/forma inesperada numa mutação é `uncertain`, numa leitura `unavailable`. Dicas de capacidade (`access`): `manage` = a lista de vínculos da organização responde 200 (como W2) ou administrador global; `apply` = alguma permissão `change.apply` ativa nesta organização em `GET /auth/me/grants` (o alcance sobre o ativo é julgado pelo SERVER na prévia/confirmação). Leitor nunca recebe nenhuma das duas.

### Provado (executado, saída literal em 2026-11-11)

- `php artisan test` (suíte inteira, depois da revisão do Gerente): `Tests: 944 passed (7366 assertions)`; arquivos novos: 28 + 6 (+ JS abaixo).
- `npm.cmd run test:unit`: `tests 109 / pass 109 / fail 0` (inclui `compliance.test.mjs`).
- `npm.cmd run typecheck` (vue-tsc): sem erros. `npm.cmd run build`: `built in 2.77s`. `vendor/bin/pint --test`: `{"result":"passed"}`.
- **Mutações (10, todas mortas e arquivo restaurado por hash):** botão Corrigir sem `canApply`; TOTP na URL do `confirm`; prévia bloqueada devolvendo a referência; percentual somando `insufficient_data`; `v-html` na evidência; polling que não pára em `completed`; criação de política sem `Idempotency-Key`; candidato que chega marcado; TOTP em `localStorage`; reenvio automático depois de `preview_stale`.
- Estados lidos e testados: `forbidden`, `not_found`, `unavailable` (503, conexão, forma), `busy` (429 com `Retry-After`), expirada (401), vazio com causa, evidência com HTML plantado chegando como texto, `insufficient_data` separado de conforme (resumo e simulação), `412` do rascunho, `409 policy_draft_changed`, `preview_stale`, `asset_busy`, `reauthentication_failed/locked`, `offline_write_not_enabled`.
- Visual no navegador embutido (SERVER **sintético** em loopback, `fake-server.mjs` só no scratchpad, nada no repositório): lista, detalhe (Regras e Resultados), assistente (3 etapas), aba do dispositivo, prévia **bloqueada** (`action_not_writable` explicado), acompanhamento de mudança (`prepared` com cancelamento solicitado) e Mudanças, em 1440×1000, e sem rolagem horizontal em 375 px nas três páginas. Mockup renderizado em 1440×1000 (loopback) e comparado a olho. Depois da revisão do Gerente: tela única (1440×1000, capturas do mockup e da WEB vistas em separado: lista+detalhe, aba Versões, Mudanças com bloqueios de ciclo), 800 px (coluna única, só a WEB) e 375 px (sem rolagem horizontal). NÃO comparado: tema escuro, densidade compacta, 800 px do mockup, assistente e diálogos do mockup lado a lado.

### Não provado / impedido

- **Fidelidade pixel a pixel NÃO declarada.** O harness `tests/visual` (DEC-099) cobre 5 telas com laboratório PostgreSQL+SERVER real (Podman); não foi estendido nem rodado. Não houve captura lado a lado com tolerância declarada, nem 800 px, nem tema escuro, nem compacto desta tela. O que houve: leitura renderizada de ambos, mesmos tokens/raios/tipografia (CSS só com tokens existentes).
- E2E Playwright e SERVER real: não executados (sem laboratório). Nenhuma chamada a SERVER real; sem teste de integração PHP↔SERVER Rust.
- Componentes Vue não rodam em teste (sem jsdom): a prova deles é o contrato por código-fonte (`ComplianceVueContractTest`) + inspeção visual.
- Ambiente do worktree: `vendor/` copiado do checkout principal e `composer dump-autoload` local (o `vendor` ligado por junção carregava o `app/` do checkout principal), `node_modules` por junção, `.env` vazio local (ignorado pelo Git). Nada disso entra no commit.

### Revisão do Gerente (2026-11-11): mestre-detalhe e bloqueios de ciclo

- **Tela única como o mockup** ("Padrões e conformidade"): KPIs, lista à esquerda (280 px a partir de 1000 px, uma coluna abaixo disso), política à direita com abas **Regras / Dispositivos / Versões** (+ Exceções e Escopo, que o mockup não tem). URL `?policy={id}&tab=` na MESMA página; escolher política, aba, filtro ou página é recarga **parcial** do Inertia (`only: selected, tab, detail`; lista e KPIs não são relidos). Sem `policy` na URL a primeira da lista fica escolhida. `compliance/policies/{id}` redireciona para a tela única. Testes ajustados (`detail.*`) e 3 novos (mestre-detalhe, recarga parcial, cartão automático).
- **Correções automáticas (7 d)** agora com dado real: mudanças de origem `automatic` dos últimos 7 dias (`GET changes?origin=automatic`, até 100), com a nota "desligada por padrão". Zero é zero de verdade; falha de leitura mostra "—".
- **Aderência ▲/▼ em 7 d**: diferença entre dois percentuais da tendência que o SERVER entregou (sem recálculo de conformidade).
- **Bloqueios de ciclo** (`change-cycle-blocks`): área na página Mudanças só para administradores (`CycleBlocks.vue`): lista (abertos/liberados) e "Liberar" com motivo, `If-Match` e `Idempotency-Key`; a recusa do SERVER (403/409/412) chega com o código.
- Rótulos do mockup: "+ Nova", chips Todas / Com violações (filtro sobre a lista carregada) / Retiradas, severidade em texto maiúsculo, ids `R1`, versões com selo `vN`, "Diff" (contra a versão anterior) e "Restaurar", "Importar de referência" e "+ Regra" na aba Regras (abrem o assistente na etapa 3, com a importação aberta).
- **Selo do menu / KPI "Em conformidade" da Visão geral**: o shell (`HandleInertiaRequests`) só lê organizações, papéis e instância; não há leitura barata do resumo. Dívida registrada, não feito.

### Afastamentos restantes do mockup

1. Chips por fabricante (Cisco, Fortinet, Aruba) **omitidos**: a política não tem fabricante; o campo "Fabricante / sistema" do assistente também (aceito pelo Gerente).
2. Por regra, o mockup mostra "N falhas" e um interruptor: **sem API** de falhas por regra nem de ligar/desligar regra; omitidos.
3. Aba "Dispositivos": linhas por (dispositivo, regra) com selos e evidência, não o percentual por dispositivo (o SERVER não entrega esse agregado).
4. Abas extras Exceções e Escopo (API existente, sem desenho no mockup).
5. Barra inferior móvel sem Conformidade (DEC-103; aceito pelo Gerente).
6. Aba Conformidade do dispositivo: o mockup a põe primeira; aqui fica depois de Cadastro, porque a ordem das abas já divergia (aceito pelo Gerente se o mockup não a tem na mesma ordem).

### Lacunas do SERVER / API (pendências, nenhuma rota inventada)

- Não há contagem de dispositivos do escopo antes de simular: a etapa 2 diz isso e a contagem vem de `assets_in_scope` da simulação (etapa 3). Candidatos (`import-reference`, `from-diff`) e simulação são **por política salva**: numa política nova só valem depois do primeiro "Salvar rascunho" (o SERVER recusa rascunho inválido, então a política nasce ao salvar a etapa 3; não há "salvar a cada etapa").
- `listPolicies` não traz nº de ativos, autor nem última execução; não há contagem de falhas **por regra** fora da simulação/resultados. Os cartões mostram regras, versão, rascunho, tempo e os contadores de `summary.by_policy`.
- `by_site` só traz `site_id` (a WEB busca o nome em `GET sites`); resumo por política com `days`/`trend` e filtro `policy` foram usados como no OpenAPI.
- `allow_offline` **não é oferecido** (não há como saber se a organização o habilitou; vai sempre `false`). Se o SERVER expuser um indicador, a tela passa a oferecer.
- TOTP: administradores leem `change-settings`; para os demais o campo é opcional na tela e o SERVER recusa a confirmação sem código quando a organização exige (padrão). Um indicador de leitura para todos os membros evitaria esse caso.
- `steps`/`events` de `getChange`, `steps`/`preconditions` da prévia são `object` sem esquema no OpenAPI: a tela mostra `command|rendered|text` quando string e, senão, os escalares; pedir esquema ao SERVER (T5).
- "Selo do menu" com o percentual e o KPI "Em conformidade" da Visão geral: não feitos (sem leitura barata no shell). Os dois cartões da Visão geral entraram.
- `quantifier` de `block_present` está no editor; `when` não é editável (é preservado ao salvar).

### Dívidas conhecidas

- Corpo de documento passa por `ConvertEmptyStringsToNull`/`TrimStrings` do Laravel (um texto só com espaços nas pontas é aparado; um objeto vazio vira lista): o construtor da tela nunca emite vazio e o SERVER é quem valida; chaves numéricas de `params` virariam lista.
- Polling da simulação é de 2 s e o da mudança de 3 s, sem recuo exponencial; ambos páram em falha de leitura (a pessoa recarrega).
- "Corrigir tudo" cobre as violações corrigíveis **da página carregada** do ativo (até 20 passos; o excedente é dito); a Pergunta 13 (entre ativos) segue fora da v1.
- Aba do ativo lê `GET policies/{id}` de cada política com violação (em paralelo) só para extrair a referência de correção da revisão **vigente**; resultado de revisão antiga não oferece correção.

### Revisão do Sênior (WEB), correção WEBFIX

- **Mutação com 503 não é recusa definitiva** (`RelaysCompliance`): 5xx numa mutação (POST de `changes`, `changes/{id}/confirm`, `policies/{id}/publish` e as demais) é sempre `uncertain`, **inclusive 503 `database_unavailable`**, que pode ser falha no COMMIT depois da escrita. Só uma lista FECHADA de códigos que o contrato documenta como "nada gravado" vira recusa (`refused`, com o código à vista): `artifact_storage_unavailable` e `artifact_corrupt` (o armazenamento é lido antes de qualquer escrita). Leitura com 5xx continua `unavailable`. `lib/compliance.ts`: o texto do 503 recusado agora diz "recusou antes de gravar" e os dois códigos têm mensagem própria; um 503 com código novo cai em "incerta", nunca em "nada foi gravado". Prova: `ComplianceScreenTest::test_a_503_on_a_mutation_is_uncertain_unless_the_code_is_on_the_closed_nothing_written_list` (três mutações × `database_unavailable`, sem código, código da lista e código novo).
