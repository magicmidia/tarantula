# Guardas de "Em breve" e dados fictícios; auditoria de acessibilidade final (07-T13)

Parte do contrato da OND-07 (roadmap 3.7 e 5.2/5.3; DEC-113). Trilha `GUARD`. Cobre só a WEB (`Tarantula-WEB`); nenhuma regra de negócio mudou.

## Arquivos

| Arquivo | Papel |
|---|---|
| `Tarantula-WEB/tests/Feature/NoMockDataTest.php` | varredura estática, censo de rotas Inertia, sentinelas, botão inerte (PHPUnit) |
| `Tarantula-WEB/tests/e2e/no-placeholders.spec.ts` | percurso E2E de toda página navegável (administrador global e leitor) |
| `Tarantula-WEB/tests/e2e/a11y-rotulos.spec.ts`, `a11y-teclado.spec.ts`, `a11y-zoom.spec.ts`, `a11y-contraste.spec.ts` | auditoria de acessibilidade |
| `Tarantula-WEB/tests/e2e/support/{guard,a11y}.ts`, `support/mockup-literals.json` | núcleo compartilhado; a lista de literais do mockup é fonte única (o PHP lê o mesmo JSON) |
| `Tarantula-WEB/tests/e2e/{playwright.config.ts,global-setup.ts,fake-server.mjs}` | configuração própria (fora do `playwright.config.ts` do harness visual) e SERVER falso em loopback; fora da lista de propriedade, criados por necessidade |

Comandos (em `Tarantula-WEB`, com `npm run build` feito; Microsoft Edge instalado, nenhum navegador é baixado):

```
php artisan test --filter=NoMockDataTest
npx playwright test -c tests/e2e/playwright.config.ts          # sobe o SERVER falso (18311) e php -S (18310), entra como admin e leitor
E2E_BASE_URL=http://127.0.0.1:18100 E2E_STATE_ADMIN=... E2E_STATE_LEITOR=... npx playwright test -c tests/e2e/playwright.config.ts   # laboratório com o SERVER real
```

## O que cada guarda prova

**`NoMockDataTest` (PHP).** (1) Varre `resources/js`, `resources/views`, `app`, `lang`, `routes` e `config` atrás de "em breve", "coming soon", `TODO`, `FIXME`, lorem ipsum, `aria-disabled="true"` e dos 42 literais do mockup (`Tarantula App.dc.html`: hostnames, modelos, IPs, pessoas, políticas, sites, textos com números). (2) Confere que cada literal bloqueado ainda existe no mockup (lista obsoleta falha). (3) Censo de rotas: abre **toda** rota GET do roteador como administrador global e como leitor, com um SERVER falso que responde vazio, e exige que as props de cada página Inertia não tenham literal do mockup nem "em breve"; exige que as telas principais tenham sido renderizadas (não passa vazio) e que a organização sentinela do SERVER chegue ao seletor de toda página. (4) Sentinelas: total `987654`, fabricante, organização, usuário e hostname só aparecem porque o SERVER os devolveu. (5) Nenhum `<button>` sem ação (`@click`/`v-on`/`v-bind`/`submit`/`reset`).

**`no-placeholders.spec.ts` (E2E).** Percorre a WEB em largura a partir de `/` seguindo os links de navegação, conteúdo e rodapé e as abas (`role=tab`), e varre texto visível e atributos (`aria-label`, `title`, `placeholder`, `alt`, `<option>`, título). Falha com "em breve", enchimento, literal do mockup, `aria-disabled` sem justificativa ou link de navegação sem destino. A seção 5.2 do roadmap pedia também "como leitor": o percurso roda nos dois papéis.

**Controle positivo (todos os guardas).** Cada um planta o proibido e exige o alarme, e planta o correto e exige silêncio: texto, atributo, literal, navegação inerte, exceção só do arquivo/frase declarados, `props` com dado do mockup, botão inerte, campo sem rótulo, id duplicado, referência ARIA quebrada, foco sem indicador, armadilha de teclado, `<dialog>` não modal (foco escapa), estouro horizontal, texto de baixo contraste e texto translúcido; e "texto plantado em página real" no E2E.

**Exceções (dívida declarada, não permissão).** Cada uma casa arquivo/frase/rota exatos e é conferida contra obsolescência: se a ocorrência some, o teste falha pedindo para apagar a exceção. São 2 de "em breve" + 1 de `aria-disabled` + 1 de contraste (ver "Não corrigidos").

## Achados corrigidos (arquivos tocados do produto)

| Achado (medido) | Correção mínima | Arquivo |
|---|---|---|
| Item "Integrações" das Configurações sempre desabilitado com selo "Em breve" em toda tela de Configurações (a seção virou "Exportação Git" na OND-03) | removido o item; o selo agora só diz "Selecione" (item que depende de organização ativa) | `Components/SettingsLayout.vue` |
| Ramos mortos "Em breve" do menu lateral e da barra móvel (todo item tem destino) | removidos | `Components/AppLayout.vue` |
| Prop `empty` do cartão da Visão geral com selo "Em breve", sem uso | removida | `Components/OverviewCard.vue` |
| Zoom 200% (janela de 720 px): a legenda da topologia aberta, ancorada à esquerda, passava da janela e a página rolava na horizontal (742 > 720) | abre para a esquerda abaixo de 1100 px | `resources/css/o5-topology.css` |
| Contraste: no interruptor desabilitado o texto de dica ("Estado indisponível agora") ficava a 60% de opacidade, 2,44:1 no claro e 3,14:1 no escuro | o desabilitado esmaece só o trilho; nome e dica mantêm a cor | `resources/css/app.css` |

Os dois últimos foram vistos falhando antes da correção (RED) e passam depois; os três primeiros foram acusados pela varredura estática antes de serem removidos. Nenhuma outra mudança visual. **Não executado:** a comparação visual com o mockup (`tests/visual`, `tests/geometry`) não foi rodada (exige o laboratório); a retirada de "Integrações" da lista de Configurações pode alterar a variante `configuracoes`, e as máscaras `.primary-nav .nav-badge` do harness passam a não casar nada (inofensivo). O Gerente decide se a variante precisa de nova rodada.

## Não corrigidos (decisão ou dívida)

1. **Busca global desabilitada** (`AppLayout.vue`, `aria-label="Buscar (em breve)"`, campo `disabled`): é o item P-07 do roadmap (remover, adiar ou implementar), sem decisão registrada. Exceção declarada nos dois guardas.
2. **KPIs da Visão geral "Em conformidade", "Alertas críticos" e "Mudanças de config"** (`Pages/Overview/Index.vue`, "Em breve · sem dados de ... ainda"): a Visão geral não recebe fonte para eles (`OverviewController` não consulta conformidade nem alertas), embora a conformidade (04-T13) e os alertas (04-T14) existam. Ligar às APIs ou retirar o cartão é decisão do Gerente (e mexe no mockup). Exceção declarada.
3. **Dica "mova o mouse — a teia reage" do login**: `#5F6E69` sobre o painel escuro dá 3,49:1 (mínimo 4,5), cor do mockup aprovado; trocar muda o pixel do gate visual (DEC-099). É texto decorativo da animação. Exceção declarada em `a11y-contraste.spec.ts`.
4. **`aria-disabled` das Configurações por organização** (`SettingsLayout.vue`): item desabilitado com selo "Selecione" e dica quando não há organização ativa. Não é por permissão (o critério 5.2 literal), mas o estado diz a ação disponível; exceção declarada, a confirmar pelo Gerente.
5. **Item "Contas de serviço" visível a todos os papéis** (dívida conhecida, 06-T10): o papel local ainda não chega à WEB; o SERVER decide e quem não administra vê a tela sem permissão. Registrado, não corrigido, até o SERVER expor o papel local.
6. **`aria-describedby` para `<campo>-error`** (por exemplo `#v3-cred-profile-error` no diálogo "Editar dispositivo"): o campo traz a referência fixa e o erro só é montado quando existe. O leitor de tela ignora o id ausente; o guarda tolera apenas esse padrão (`-error`).

## Impedido, não executado e limites

- **axe-core não está instalado** (`@axe-core/playwright` ausente de `package.json` e de `node_modules`). **Pedido P-01 ao Gerente: aprovar a devDependência `@axe-core/playwright`** para acrescentar as regras restantes (relações ARIA, tabelas, tamanho de alvo). Enquanto isso, rótulos, nomes, landmarks, ids, ARIA, teclado, zoom e contraste são verificados por código próprio (`support/a11y.ts`) e **não equivalem a uma varredura axe**.
- **SERVER real**: o E2E roda contra um SERVER falso (`fake-server.mjs`, dados de ensaio, listas vazias e um ativo). Telas e estados que dependem de dados reais do SERVER (tabelas cheias, resultados de conformidade, terminal com sessão, topologia com grafo, alertas abertos, diff) **não foram percorridos com dado**; o modo `E2E_BASE_URL` existe para o laboratório e **não foi executado** (sem laboratório nesta tarefa).
- Contraste: calculado em temas claro e escuro nas 30 páginas do administrador e na tela de entrada; fundo com imagem ou gradiente é contado como indeterminado (0 nas telas medidas); item desabilitado é isento (WCAG 1.4.3); texto em região `aria-busy` (65% de opacidade por desenho, transitório) não é medido.
- Zoom: 200% emulado por janela de 720×500 px com escala 2 (equivale ao zoom do navegador); **não** foi medido o reflow a 400% (320 px) nem o espaçamento de texto (1.4.12).
- Teclado: campos de data/hora (vários Tab no mesmo elemento) são isentos de armadilha e do indicador de foco do elemento (o realce é do segmento, do navegador). Foco visível medido por contorno ou sombra computados; **não** medido o contraste do indicador (2.4.11/1.4.11). Leitor de tela real (NVDA/VoiceOver) **não** foi usado.
- Só Microsoft Edge (Chromium); Firefox e Safari fora.
- Páginas percorridas pelo link, a partir de `/`: rotas sem link (detalhes por id de outros recursos) só entram pelo censo PHP.

## Verificação (executado em 13/11/2026)

Ver o relatório da trilha para a saída literal; resumo: `php artisan test` (1204 passados, 12398 asserções), `vendor/bin/pint --test` (passed), `npm run typecheck` (0 erros), `npm run build` (ok), `npm run test:unit` (290/290) e a suíte E2E de `tests/e2e` (`30 passed (5.1m)`; 30 páginas do administrador, 27 do leitor, 1857 textos medidos no claro e 1870 no escuro, 61 aberturas de diálogo verificadas). Mutações (8, todas mortas, restauradas por hash): marcador "em breve" sem regex; exceção válida para qualquer arquivo; `mockHits` cego; censo sem página renderizada; botão inerte aceito; exceção obsoleta aceita; regressão real do selo "Em breve" nas Configurações; organização sentinela fixa.

Ambiente do worktree: `node_modules` e `vendor` são junções para os do checkout principal; como o Laravel deduz o caminho base de `vendor`, as execuções PHP aqui precisam de `APP_BASE_PATH` apontando para `Tarantula-WEB` do worktree (senão testam o código do checkout principal) e de um `.env` local sem `TRUSTED_PROXIES` (dois testes de proxy leem o ambiente).

## Atualização OVR

Trilha `OVR`, WEB. Resolve o achado 2 de "Não corrigidos": os KPIs "Em conformidade", "Alertas críticos" e "Mudanças de config" da Visão geral passam a ler o SERVER (DEC-113); as exceções correspondentes saíram dos dois guardas (`NoMockDataTest::KNOWN_DEBT` e `tests/e2e/support/guard.ts`, que `no-placeholders.spec.ts` consome). Restam as exceções da busca global (P-07), do `aria-disabled` das Configurações e do contraste do login.

| KPI | Operação do SERVER (já existente) | Como a tela usa |
|---|---|---|
| Em conformidade | `GET /organizations/{id}/compliance/summary?days=1` (`getComplianceSummary`) | `totals`: o percentual é o do SERVER (nunca recalculado); a barra divide conforme / sem dados / violação+erro (sem "não se aplica"); texto "N divergentes · N falhas · N sem dados" |
| Alertas críticos | `GET /organizations/{id}/alerts?state=open&severity=critical&limit=3` (`listAlerts`) | `counts.open.critical` "de" `counts.open.total` (da organização inteira); tipo e assunto dos 3 primeiros (sem `detail`) |
| Mudanças de config | `GET /organizations/{id}/changes?limit=100` (`listChanges`, `change.read`) | mudanças pedidas nas últimas 24 h por `created_at_unix_seconds` (até 3 páginas, teto declarado); falhas/incertas à parte; dispositivos e solicitantes distintos |

Os três chegam no bloco `operational` do `OverviewController` (mesma regra dos cartões de coletas: só uma organização; o administrador global só lê a pedido, `?activity=1`, por causa da auditoria de leitura, DEC-105). Cada fonte tem estado próprio (`ready`/`forbidden`/`unavailable`); 403, falha ou forma fora do contrato nunca vira zero, e a sessão expirada em qualquer uma redireciona ao login. Só os campos conhecidos saem do PHP (motivo da mudança, passos, evidências e `detail` do alerta não passam). A paginação por janela de `jobs` virou `windowedPages`, compartilhada com `changes`.

**Lacuna declarada (decisão de produto, sem SERVER novo).** O SERVER não tem operação que liste versões de configuração da organização inteira (só `GET .../assets/{id}/versions`, por ativo), nem linhas adicionadas/removidas, nem "fora da janela" por mudança. Por isso "Mudanças de config" usa as mudanças do SERVER (`listChanges`) e **não** mostra "+212 −96 linhas" nem "3 fora da janela" do mockup, para não inventar número. Se o produto exigir esses dois indicadores, é preciso uma operação de resumo no SERVER (código/OpenAPI novos): pergunta ao Gerente.

**Visual.** Mesmos cartões, classes e posição do mockup (`.ov-kpi`, `v4-kpi-of/unit/bar`, `.pill` para os dispositivos do alerta); o número de alertas e o aviso de falha usam `--err-text`/`--warn-text` (contraste) no lugar de `--err`/`--warn`; o cartão leva o link da tela de origem, e o hover é o dos demais KPIs com link. Nenhum CSS novo. **Comparação visual `tests/visual`: não executada** (exige o laboratório).

**Verificação (13/11/2026, worktree).** `vendor/bin/phpunit` completo: `OK (1215 tests, 12532 assertions)`; `vendor/bin/pint --test`: passed; `npm run typecheck`: 0 erros; `npm run build`: ok; `npm run test:unit`: 297/297; E2E `tests/e2e`: `30 passed (5.2m)` (o guarda passa sem as 2 exceções). Testes novos: `tests/Feature/OverviewKpisTest.php` (11) e `tests/js/overviewKpis.test.mjs` (7). Mutações (8, todas mortas, arquivos restaurados): barra inclui "não se aplica"; automática conta como pessoa; 403 tratado como erro; motivo livre repassado; paginação sem checar a janela; falha de conformidade vira zero; alertas sem `severity=critical`; 401 de alertas ignorado. Os cartões com dado real só foram exercitados com SERVER falso: o E2E não tem alerta, mudança nem resultado de conformidade.

## Varredura axe

**Decidido.** DEC-134 aprovou a devDependência `@axe-core/playwright` 4.14.0 (commit `c1b3dbe`); esta varredura a usa. O pedido P-01 da seção "Impedido" acima fica atendido por essa aprovação; o texto anterior não foi reescrito.

**Implementado.** `Tarantula-WEB/tests/e2e/a11y-axe.spec.ts` (novo). Não alterou `support/a11y.ts` nem código de produto.
- `AxeBuilder` com `wcag2a`, `wcag2aa` e `wcag21aa`; boas práticas desligadas.
- Falha em impacto `serious` e `critical`, nó a nó. `moderate` e `minor` são contados e impressos, sem falhar.
- Percorre as mesmas telas do `crawl` (páginas e abas) como administrador global e como leitor, em claro e escuro; a tela de entrada, nos dois temas.
- Exceções em `AXE_DEBT`: regra, rota e seletor exatos, com justificativa. Exceção sem ocorrência falha pedindo para apagá-la.
- Controle positivo: `<img>` sem `alt` e `<button>` sem nome, plantados numa página de teste e numa página real (administrador), são acusados como `image-alt` e `button-name` (critical). Página limpa passa. A exceção vale só para regra, rota e seletor declarados.

**Testado (executado em 13/11/2026, Microsoft Edge, SERVER falso).**

| Grupo | Páginas (telas com abas) | Serious/critical | Moderate/minor (nós) |
|---|---|---|---|
| administrador global, claro | 30 (43) | 0 | 0 / 0 |
| administrador global, escuro | 30 (43) | 0 | 0 / 0 |
| leitor, claro | 27 (40) | 0 | 0 / 0 |
| leitor, escuro | 27 (40) | 0 | 0 / 0 |
| tela de entrada, claro e escuro | 1 cada | 0 | 0 / 0 |

- Exceções declaradas: nenhuma (`AXE_DEBT` vazia).
- O contraste de 3,49:1 da dica da teia no login não foi acusado pelo axe, e não há exceção duplicada. Na tela de entrada, o axe deixou 10 nós de `color-contrast` como indecididos em cada tema; não investiguei quais são. A exceção já declarada em `a11y-contraste.spec.ts` continua valendo.
- `npx playwright test -c tests/e2e/playwright.config.ts a11y-axe`: 10 passed (3.7m), com a versão final do spec.
- Suíte e2e inteira (`npx playwright test -c tests/e2e/playwright.config.ts`), com assets do próprio worktree: 40 passed (7.7m).
- `npm run typecheck` (`vue-tsc --noEmit`, que inclui `tests/e2e`): saída 0.
- Achados reais de serious/critical nas telas medidas: nenhum. Nada foi corrigido.

**Lição de ambiente.** A primeira suíte inteira rodou com `public/build` em junção para o checkout principal e deu 5 falhas (contraste e zoom das Configurações e da topologia, "Em breve" nas Configurações). A causa foi o build do checkout principal, anterior à 07-T13 (ainda contém "Integrações"). Com `npm run build` feito no próprio worktree, as 5 falhas sumiram. Os guardas E2E só valem com assets gerados do mesmo código.

**Não executado e limites.**
- O axe varre estados de página e abas, não diálogos nem painéis abertos. O teclado percorre esses diálogos, mas sem axe.
- Dados reais do SERVER não foram usados; o SERVER era o falso.
- Só Microsoft Edge (Chromium). Regras WCAG 2.2 e boas práticas ficam fora por desenho.
- Os nós `color-contrast` indecididos do login não foram examinados um a um.
