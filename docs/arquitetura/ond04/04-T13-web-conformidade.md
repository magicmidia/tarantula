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
