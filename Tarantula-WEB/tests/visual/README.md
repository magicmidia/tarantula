# Harness de comparação visual mockup × WEB

Critério: **DEC-099** (`docs/DECISOES.md`). Fidelidade da WEB é medida por captura Playwright do mockup e da WEB em 1440×1000 e 390×844, tema claro/escuro e densidade confortável/compacta, com tolerância de **0,1 %** dos pixels. Antialiasing de fonte é aceito e registrado. Plano: `docs/superpowers/plans/2026-10-21-ond01-fechamento-visual.md` (tarefa F1b).

Ferramenta de teste: não é código de produto. Não adiciona dependências (usa `@playwright/test` já instalado) e não baixa navegadores: usa o **Microsoft Edge** instalado (`channel: 'msedge'`).

## Estado

Situação em 2026-10-22 (rodada F1f: barra inferior móvel da WEB conforme **DEC-103**; a WEB abre Usuários e Configurações por essa barra em 390×844; rodada F1g: projeto `compare` serial, captura do mockup refeita, 40/40 em duas execuções seguidas). Rodadas anteriores (F1e, F1e2 e F1e3: máscaras do shell, modo `text`, avatar do topo, rodapé de Configurações 390, trava de execução e Visão geral habilitada) estão no histórico desta seção. Execuções datadas abaixo, no `report/compare.json` e no `mockup/manifest.json`.

| Item | Situação |
|---|---|
| Harness (config, máscaras, captura, comparação, controles) | Implementado em `playwright.config.ts` e `tests/visual/` |
| Captura do mockup (40 PNG + manifesto, conteúdo mascarado) | **Executada três vezes** (15:31–15:32, 15:44–15:45 e 15:55–15:56, -03:00). A terceira incluiu a máscara do avatar do topo (F1e2) e alterou 17 PNG: os 16 de 390×844 (as 4 telas autenticadas e a Visão geral, que usam a máscara do avatar) e 1 de Dispositivos 1440 (variação de bytes já registrada abaixo); a Visão geral (F1e3) não exigiu nova captura, porque a máscara do conteúdo já existia. 40 de 40 capturas em cada execução, fontes carregadas em todas, `conteudoMascarado: true`, 81 entradas de máscara no manifesto da última. Entre as execuções, 38 PNG têm bytes idênticos; 2 variam (`dispositivos 1440 claro confortável`: 268 px, máx. 42 por canal; `usuarios-permissoes 390 escuro compacto`: 45 px, máx. 31 por canal). Sem efeito na contagem do gate: a comparação dá 0 px nas duas versões. Rodada F1g: a captura foi **refeita uma vez** (`--project=capture-mockup`, 40 de 40, 62 s, `mockup/manifest.json` de 2026-10-22 08:53:40 -03:00). O manifesto passou a trazer o motivo DEC-103 das máscaras dos itens 3 a 5. Dos 40 PNG, 39 têm bytes idênticos aos da captura anterior e 1 varia (`visao-geral 390×844 claro compacto`); a comparação continua 40/40 com 0 px (ver Resultados) |
| Controles do harness (8) | **Executados: 8 aprovados** em 15:31 (`harness-control`: positivo, negativo, parser, máscara dentro e fora da área, máscara de texto (troca do texto aprovada; troca do ponto vizinho reprovada, 100 px), determinismo do login) |
| Comparação contra a WEB do laboratório (`127.0.0.1:18100`, sessão `admin`, organização `Alfa Telecom (sintético)`) | **Rodada F1g: duas execuções completas seguidas, serial (`workers: 1`), 40/40 e 0 px em ambas** (tempos e tabela na seção Resultados). Rodada F1f (DEC-103): três execuções completas, com paralelo. Última execução da F1f (`report/compare.json`, 08:49:45 -03:00): **40 aprovadas, 0 reprovadas, 0 em erro, 0 ignoradas**; 0 px em todas as variantes. Na primeira execução completa, **3 variantes falharam**: `usuarios-permissoes` 1440×1000 claro confortável (a tela não abriu; a página ficou em `/`), `usuarios-permissoes` 390×844 claro confortável e `configuracoes` 390×844 escuro confortável (timeout de 120 s esperando a resposta da troca de organização). Isoladas (`--workers=1`), as três passam com 0 px, e a execução seguinte deu 40/40. Causa não confirmada; ver Limites (workers em paralelo). Build da WEB `public/build/manifest.json` de 08:42:56 (sem alteração durante as execuções). Execuções anteriores (F1e a F1e3) estão no histórico desta seção |
| Fidelidade da WEB | **Não declarada.** 40 de 40 aprovadas com as máscaras declaradas. Isto não é declaração de fidelidade: o conteúdo principal das 5 telas (Visão geral, Dispositivos, Usuários e permissões, Configurações e os campos do Login) está mascarado, e o shell passa com máscaras de demonstração e de geometria declaradas. Ver Limites |

Laboratório: ambiente de renderização com dados sintéticos (`docs/desenvolvimento/lab-visual/README.md`). Não é homologação.

### Resultados da comparação (proporção de pixels diferentes; gate 0,1 %)

| Tela | 1440×1000 (claro/escuro, confortável/compacto) | 390×844 (claro/escuro, confortável/compacto) |
|---|---|---|
| Visão geral | aprovada, 4 de 4 (0 px) | aprovada, 4 de 4 (0 px) |
| Dispositivos | aprovada, 4 de 4 (0 px) | aprovada, 4 de 4 (0 px) |
| Usuários e permissões | aprovada, 4 de 4 (0 px) | aprovada, 4 de 4 (0 px) |
| Configurações | aprovada, 4 de 4 (0 px) | aprovada, 4 de 4 (0 px), com as máscaras F1e2 (avatar do topo e rodapé da WEB) |
| Login | aprovada, 4 de 4 (0 px; a área comparada é pequena, ver Limites) | aprovada, 4 de 4 (0 px) |

Total na F1g (`compare` serial, `workers: 1`; duas execuções completas seguidas): **40 de 40 aprovadas** em cada uma, 0 reprovadas, 0 em erro, 0 ignoradas, 0 px em todas; tempo de 45,1 s e 44,9 s no Playwright (46 s cada pelo relógio). Relatório `report/compare.json` da segunda execução, 81 máscaras declaradas. Os 0 px valem para as máscaras declaradas (manifesto da captura de 2026-10-22 08:53:40 -03:00). O conteúdo mascarado não é comparado (ver Limites).

Visão geral (F1e3): a tela foi habilitada; a máscara do conteúdo (`[data-screen-label="Visão geral"]`, lado ambos, motivo DEC-093 "dados reais × demonstração") inclui a barra de filtros e de ações, que faz parte do conteúdo. O shell é o mesmo das outras telas. Nenhuma máscara adicional foi necessária.

Organização de referência usada em todas as variantes autenticadas: `Alfa Telecom (sintético)` (campo `organizacaoReferencia` do relatório).

Contagens exatas por variante: `report/compare.json` (campo `resultados`). Medidas por elemento: seção Medidas do shell.

## Pré-requisitos

- Windows com Microsoft Edge instalado (`C:\Program Files (x86)\Microsoft\Edge\Application\msedge.exe`).
- Internet no navegador para o mockup: ele carrega **Manrope** e **JetBrains Mono** do Google Fonts. Se as fontes não carregarem, o harness **falha** (não captura).
- Para a comparação: WEB em `BASE_URL` (padrão `http://127.0.0.1:8000`) e, para telas autenticadas, um `storageState` do Playwright em `WEB_STORAGE_STATE` gerado pelo laboratório (`.local/lab`, ignorado no Git). Sem isso, `compare` falha com mensagem explícita. A sessão expira por inatividade: gere de novo com `.local/lab/auth-state.cmd admin` se necessário.

## Comandos

Executar a partir de `Tarantula-WEB/`. No PowerShell, `npx.cmd` se necessário.

```bash
# 1. Captura de referência do mockup (40 PNG em __generated__/mockup/ + manifest.json; conteúdo mascarado)
npx playwright test -c playwright.config.ts --project=capture-mockup

# 2. Comparação com a WEB (exige WEB rodando e, para telas autenticadas, WEB_STORAGE_STATE)
BASE_URL=http://127.0.0.1:18100 WEB_STORAGE_STATE=<caminho>/admin.json \
  npx playwright test -c playwright.config.ts --project=compare

# 3. Controles do próprio harness (positivo, negativo, parser, máscara, determinismo do mockup)
npx playwright test -c playwright.config.ts --project=harness-control

# Uma variante: filtrar pelo nome do arquivo (regex)
npx playwright test -c playwright.config.ts --project=compare -g "dispositivos__390x844"
```

Não há scripts novos no `package.json` (o dono do arquivo não foi alterado). `npm run test:e2e` executa `playwright test` com este config e, portanto, **os três projetos**. Para rodar só o harness visual, use os comandos acima. O `tsconfig.json` da WEB não inclui `tests/visual/**`; `npm run typecheck` cobre apenas `playwright.config.ts`. Os arquivos de `tests/visual/` foram verificados com `tsc --noEmit` (strict) em uma configuração temporária fora do repositório.

**Nunca use `--update-snapshots`/`-u`** com o projeto `compare`: o baseline é o mockup, não a WEB. A configuração já define `updateSnapshots: 'none'`, mas a opção de linha de comando sobrescreve.

**Trava de execução.** Todo comando acima (os três projetos) cria `__generated__/run.lock` no `globalSetup` e o remove no `globalTeardown` (`tests/visual/run-lock.ts`). Uma segunda execução espera a primeira terminar, até 10 min; depois falha com mensagem explícita. Trava com mais de 20 min é de execução interrompida e é removida. A trava guarda o pid e o início. Para ver quem segura: `__generated__/run.lock`. Limite: a trava vale só para processos neste computador.

Paralelismo: os três projetos rodam em série (`fullyParallel: false`). O projeto `compare` fixa `workers: 1` (F1g): as variantes compartilham a sessão do laboratório e a organização ativa do servidor, e em paralelo houve falhas por corrida (ver Limites). `capture-mockup` e `harness-control` têm um arquivo cada e também rodam em série, porque o manifesto e o servidor do mockup são compartilhados. O projeto `audit` de `playwright.geometry.config.ts` (outro dono) ainda usa 4 workers e tem o mesmo risco.

## Variáveis de ambiente

| Variável | Padrão | Uso |
|---|---|---|
| `BASE_URL` | `http://127.0.0.1:8000` | URL da WEB em loopback |
| `WEB_STORAGE_STATE` | (vazio) | Sessão do laboratório para telas autenticadas; a tela Login não usa sessão |
| `WEB_START_PATH` | `/` | Página inicial depois do login, de onde se chega às telas pela navegação |

## Saídas (`tests/visual/__generated__/`, ignorado no Git pelo `.gitignore` da raiz)

- `mockup/<tela>__<viewport>__<tema>__<densidade>.png`: capturas do mockup, **com o conteúdo mascarado conforme DYNAMIC_MASKS** (fonte de verdade da comparação).
- `mockup/manifest.json`: versão do Edge (user-agent), data, SHA-256 do mockup, `conteudoMascarado`, lista `mascaras` (com lado, viewport e motivo), `telasNaoImplementadasNaWeb`, tamanho de cada captura e resultado da verificação das fontes.
- `web/<mesmo nome>.png`: captura da WEB (já com as máscaras), salva a cada comparação.
- `diff/<mesmo nome>.png`: imagem de diferenças do Playwright, quando reprovada.
- `report/compare.json`: resultado por variante (status `pass`/`fail`/`erro`/`ignorada`, pixels, proporção, `organizacaoReferencia`, observação, fontes) e as máscaras usadas.
- `report/compare-rows.jsonl`: registro bruto da execução (usado para montar o relatório no teardown).
- `mockup-baseline/`: espelho das capturas com o nome que o Playwright usa em `toHaveScreenshot` (ver abaixo).
- `harness-control/`: baselines sintéticos dos controles.
- `test-results/`: saída padrão do Playwright (inclui o diff/atual/esperado de cada falha).

A tabela da comparação é impressa no stdout ao final.

## Contrato que a WEB deve cumprir

O harness não conhece as rotas da WEB; ele usa o que o usuário vê. Para que a comparação funcione, a WEB precisa:

1. **Elemento raiz de cada tela** com `data-screen-label` igual ao texto do mockup: `Visão geral`, `Dispositivos`, `Usuários e permissões`, `Configurações`, `Login`. A espera de carregamento usa esse atributo, com timeout de 15 s por variante. As máscaras também usam esse atributo.
2. **Navegação** (`<nav>` com links de papel `link`) com os textos do mockup: `Visão geral`, `Dispositivos`, `Usuários`, `Configurações`. No móvel (390×844), a WEB abre as telas pela **própria barra inferior** (`nav.mobile-nav`), conforme `WEB_MOBILE_BOTTOM_NAV` em `screens.ts` (DEC-103: Visão geral, Dispositivos, Agendamentos, Usuários, Configurações; `Usuários` só existe para o administrador global). No mockup, o móvel segue `MOBILE_BOTTOM_NAV` (`Visão geral`, `Dispositivos`, `Topologia`, `Conformidade`, `Alertas`): `Usuários` e `Configurações` são abertos pela barra lateral em 1440×1000 e a página é redimensionada depois. O lado do mockup não usa `WEB_MOBILE_BOTTOM_NAV`, e a WEB não usa `MOBILE_BOTTOM_NAV`.
3. **Tela de login** em `/login`, sem sessão. As demais telas são abertas com `WEB_STORAGE_STATE`.
4. **Tema e densidade** lidos do armazenamento local no carregamento, antes da primeira renderização:
   - `localStorage['tarantula-theme']` = `light` | `dark` (já usado por `resources/js/app.ts`);
   - `localStorage['tarantula-density']` = `comfortable` | `compact`. **Chave nova**: o dono do shell (F2) deve adotá-la. Não confundir com o mockup, que usa `confortavel`/`compact` no estado interno.
5. **Fontes** Manrope e JetBrains Mono carregadas (hospedagem local, DEC-096). Se não carregarem, o harness falha.
6. **Seletor de organização da barra** (DEC-092): `<select id="organizacao-ativa">` com a opção `Todas as organizações` e uma opção por organização da sessão. Em telas autenticadas, o harness escolhe a **primeira opção que não seja `Todas as organizações`** antes de navegar (`selectReferenceOrganization`, em `web.ts`), porque a tela Dispositivos sem organização ativa não leva a `/assets` (`AppLayout.vue`). A escolha é feita em **todas** as telas autenticadas, não só em Dispositivos: a organização ativa fica na sessão do servidor, que é compartilhada pelos workers em paralelo; escolher em todas mantém o estado igual em todas as variantes. O rótulo escolhido vai para o relatório.

Se a WEB não cumprir um item, o harness falha com a mensagem do item faltante. Isso é intencional.

## Como a comparação é feita

- Gate: `expect(page).toHaveScreenshot(...)` com `maxDiffPixelRatio: 0.001` (0,1 %) e `threshold` padrão do Playwright (0,2 por pixel). A comparação é do Playwright (pixelmatch com exclusão de antialiasing).
- Proporção no relatório: contagem de pixels informada pelo Playwright ÷ (largura × altura do baseline). Em falha de dimensões, o relatório registra as dimensões e não calcula proporção.
- Captura: viewport (não página inteira). Conteúdo abaixo da dobra **não** é comparado nesta versão.
- Animações desligadas por CSS e pela configuração (`reducedMotion`, `animations: 'disabled'`); cursor de texto oculto (`caret: 'hide'`).
- Locale `pt-BR`, fuso `America/Sao_Paulo`, esquema de cores claro, `deviceScaleFactor` 1.

### Máscaras (conteúdo que difere por decisão)

`DYNAMIC_MASKS` em `playwright.config.ts` lista `{ screen, selector, side, viewport?, reason }`:

- `side`: `both` (mockup e WEB), `mockup` ou `web` (elemento que existe só de um lado). A máscara é aplicada só ao lado indicado; o relatório registra o lado.
- `viewport`: nome do viewport (`1440x1000` ou `390x844`) em que a máscara vale; omitido = todos. Um elemento que só existe em um viewport não gera erro no outro.
- `mode`: `hide` (omitido; `visibility:hidden` no elemento e nos descendentes) ou `text` (só o texto fica transparente; fundo, borda e pontos permanecem). A máscara `text` existe para blocos que misturam texto com indicadores de status.

As máscaras são aplicadas **na captura, nos dois lados** (`applyMasks` em `common.ts`): modo `hide` (`visibility: hidden !important` no elemento e nos descendentes) ou modo `text` (cor do texto transparente), sem alterar o layout. O `toHaveScreenshot` não recebe máscara. O harness **falha** se um seletor não achar nenhum elemento no lado e viewport em que vale, para que máscara inoperante não passe em silêncio.

| Lado | Modo | Tela | Seletor | Viewport | Motivo |
|---|---|---|---|---|---|
| ambos | hide | Visão geral, Dispositivos, Usuários e permissões, Configurações | `[data-screen-label="<tela>"]` | todos | conteúdo difere por decisão DEC-092/093/094 |
| WEB | hide | as 4 telas autenticadas | `.org-picker` | todos | DEC-092: seletor de organização inexistente no mockup. O espaço é preservado (no móvel, a linha do seletor também) |
| ambos | hide | Login | `[data-screen-label="Login"] canvas` | todos | canvas animado do painel de marca |
| mockup | hide | Login | `[data-screen-label="Login"] > :first-child > div:nth-child(3)` | 1440×1000 | manchete e três itens do painel (copy difere por decisão) |
| WEB | hide | Login | `[data-screen-label="Login"] .login-pitch` | 1440×1000 | idem |
| mockup | hide | Login | `[data-screen-label="Login"] > :first-child > :last-child > :last-child` | 1440×1000 | indicador "todos os coletores online" (dado de demonstração do mockup) |
| mockup | hide | Login | `[data-screen-label="Login"] > :nth-child(2) > div > :not(:last-child)` | todos | formulário: usuário em vez de e-mail; sem SSO nem "Esqueci a senha" |
| WEB | hide | Login | `[data-screen-label="Login"] .login-side > form > :not(:last-child)` | todos | idem |
| mockup | hide | Login | `[data-screen-label="Login"] > :nth-child(2) > div > :last-child > span:first-child` | todos | rótulo de versão do rodapé do formulário (dado de demonstração) |
| WEB | hide | Login | `[data-screen-label="Login"] .login-meta > span` | todos | idem |
| mockup | hide | 4 telas autenticadas | `aside nav a > span:nth-child(3)` | 1440×1000 | contagem do item de navegação (248, 86 %, 7): dado de demonstração. Rótulo e ícone permanecem |
| WEB | hide | 4 telas autenticadas | `.primary-nav .nav-badge` | 1440×1000 | selo "Em breve" do item sem tela. Rótulo e ícone permanecem |
| mockup | text | 4 telas autenticadas | `aside > :last-child > :first-child` | 1440×1000 | texto do bloco do coletor ("worker-01 ativo · 3 na fila"). Ponto de status e espaço permanecem |
| WEB | text | 4 telas autenticadas | `.sidebar-bottom .server-state > span` | 1440×1000 | texto do bloco do servidor ("SERVER conectado"). Ponto de status e espaço permanecem |
| mockup | text | 4 telas autenticadas | `aside > :last-child > :nth-child(2) > :not(:last-child)` | 1440×1000 | iniciais, nome e papel do usuário. Círculo do avatar e ícone de sair permanecem |
| WEB | text | 4 telas autenticadas | `.sidebar .profile > :not(.logout-button)` | 1440×1000 | idem |
| mockup | hide | 4 telas autenticadas | `header > div > div:nth-child(2)` | 1440×1000 | subtítulo do topo (texto abaixo do H1). O H1 permanece comparado. No móvel o subtítulo não é exibido em nenhum dos lados |
| WEB | hide | 4 telas autenticadas | `.topbar-sub` | 1440×1000 | idem |
| mockup | hide | 4 telas autenticadas | `header button[title="Notificações"] > span` | todos | badge numérico do sino ("4"): dado de demonstração, sem equivalente na WEB |
| mockup | text | 4 telas autenticadas | `footer a[title="Ver changelog"]` | todos | número da versão no rodapé (v0.0.8). Chip permanece |
| WEB | text | 4 telas autenticadas | `.footer-version` | todos | número da versão no rodapé (v0.1.0). Chip permanece |
| mockup | hide | 4 telas autenticadas | `footer button[title="Bugtracker"]` | todos | botão-ícone do Bugtracker: só no mockup (não aprovado na WEB); espaço preservado |
| mockup | hide | 4 telas autenticadas | `nav[data-dc-tpl="1450"] > a:nth-child(n+3)` | 390×844 | DEC-103: itens 3 a 5 da barra inferior diferem por decisão (mockup: Topologia, Conformidade, Alertas). Itens 1 e 2 e a geometria da barra permanecem |
| WEB | hide | 4 telas autenticadas | `nav.mobile-nav > a:nth-child(n+3)` | 390×844 | DEC-103: itens 3 a 5 da barra inferior diferem por decisão (WEB: Agendamentos, Usuários, Configurações; Usuários só para o administrador global). Destaque do item ativo difere por decisão. Itens 1 e 2 e a geometria da barra permanecem |
| mockup | text | 4 telas autenticadas | `header > span` | 390×844 | iniciais do avatar do topo (`AS`; dado de sessão/demonstração). Círculo permanece. Em 1440×1000 o avatar não aparece no mockup |
| WEB | text | 4 telas autenticadas | `button.header-avatar` | 390×844 | iniciais do avatar do topo (`A(`); no móvel é botão que abre o painel da conta. Em 1440×1000 o botão fica `display:none` |
| WEB | hide | Configurações | `footer.app-footer` | 390×844 | rodapé da WEB em Configurações 390: a página da WEB é curta e o rodapé entra na janela; no mockup a tela é longa e o rodapé fica fora do viewport. Altura da página difere por decisão (DEC-093/094). Só esta combinação; espaço preservado |

O modo `text` apaga só o texto (cor transparente); fundo, borda, círculo e pontos continuam comparados. O seletor `nav[data-dc-tpl="1450"]` usa o identificador de modelo do mockup, fixo no arquivo de referência (SHA-256 no manifesto da captura).

O que **continua comparado** (o gate de 0,1 % vale para ele): shell (barra lateral, topo, rodapé, navegação móvel) em todas as telas; no Login, o logotipo e a geometria do painel, o texto "mova o mouse — a teia reage", o alternador de tema do rodapé do formulário e o fundo do formulário.

Observação: a máscara do formulário e a do painel cobrem a maior parte da tela de Login. A aprovação do Login em 1440×1000 vale só para a área restante; não é prova do formulário nem do painel.

### Telas sem implementação na WEB

`WEB_NOT_IMPLEMENTED_SCREENS` em `playwright.config.ts` lista telas cujas variantes não são comparadas. Elas aparecem no relatório com status `ignorada`. Hoje a lista está **vazia**: a Visão geral foi habilitada em F1e3 (WEB em `/`, `data-screen-label="Visão geral"`). Para desabilitar uma tela de novo, inclua o slug na lista; não faça isso sem decisão do Gerente.

### Por que o baseline é um espelho com outro nome

O Playwright troca `_` por `-` no nome que usa para o snapshot. Os PNGs do mockup mantêm o nome da especificação (`visao-geral__1440x1000__claro__confortavel.png`), e o `globalSetup` copia cada um para `mockup-baseline/visao-geral-1440x1000-claro-confortavel.png` quando as 40 capturas existem. O conteúdo é idêntico (cópia), e o `snapshotPathTemplate` do projeto aponta para essa pasta.

## Medidas do shell (1440×1000 e 390×844; Configurações, claro, confortável)

> **Histórico (rodada F1d).** Estas medidas são da rodada anterior, feitas antes das máscaras do shell e da geometria atual da WEB. Não foram remedidas na rodada F1e; não as use como estado atual. As regiões restantes da rodada F1e estão em "Regiões restantes".

Medidas de `getBoundingClientRect` em mockup e WEB, em px (x, y, largura, altura), com `y` nas coordenadas do viewport no momento da medição (no móvel, a posição vertical do rodapé depende da altura do conteúdo e da rolagem; compare as alturas e as alturas totais de rolagem: mockup 1051 px e WEB 1224 px em Dispositivos 390×844). Feitas com um script local de medição fora do repositório, na mesma sequência de abertura das capturas. Não são máscaras: todas as diferenças abaixo estão no gate.

| Elemento | Mockup | WEB | Diferença |
|---|---|---|---|
| Barra lateral (largura × altura) | 236 × 1000 | 236 × 1000 | igual |
| Bloco da marca | y 0, h 58 | y 0, h 58 | igual |
| Busca da barra lateral | y 62, h 35 | y 62, h 36 | altura +1 |
| Navegação principal (início) | y 105, h 798 | y 106, h 796 | início +1 |
| Itens de navegação (altura × passo) | h 34, passo 36 (y 109 … 433) | h 35,5, passo 37,5 (y 110 … 448) | +1,5 px de altura e de passo por item |
| Deslocamento do item Configurações (10º) | y 433 | y 448 | +15 px (acumulado; +1 no 1º item) |
| Rodapé da barra lateral | y 903, h 97 | y 902, h 98 | posição −1, altura +1 |
| Cabeçalho do topo (altura) | h 57 | h 57 | igual |
| Botões do topo (x, y, 36×36) | x 1292, 1338, 1384; y 10 | x 1292, 1338, 1384; y 10 | igual |
| Seletor de organização (WEB) | não existe | x 1105, w 177 (mascarado; espaço mantido) | DEC-092 |
| Rodapé da página (y, h) | y 960, h 40 | y 960, h 40 | igual |
| Texto do rodapé da página | x 678, y 973, h 15 | x 678, y 972, h 17 | y −1 |
| Versão no rodapé | x 1328, y 967, w 92, h 28 (botão de ícone + `v0.0.8`) | x 1362, y 966, w 58, h 29 (`v0.1.0`) | botão de ícone ausente na WEB; dado de versão |

390×844, Dispositivos (topo, rodapé e barra inferior):

| Elemento | Mockup | WEB | Diferença |
|---|---|---|---|
| Cabeçalho do topo (altura) | h 57 | h 103 | **+46** (linha do seletor de organização, y 56–92, mais espaço) |
| Conteúdo da tela (y da raiz) | y 71 | y 117 | **+46** (deslocado pela linha do seletor) |
| Ícones do topo (x, y 10, 36×36) | x 202, 248, 294, 340 | x 202, 248, 294, 340 | igual |
| Marca e título do topo | marca x 14, y 15, 26×26; título x 50, y 18 | igual | igual |
| Rodapé da página (y, h) | y 942, h 40 (linha) | y 1093, h 68 (coluna) | altura **+28** |
| Barra inferior (y, h) | y 775, h 69 | y 781, h 63 | topo **−6** (WEB mais baixa), altura **−6** |
| Itens da barra inferior (y, h; x) | y 782, h 56; x 4, 80, 157, 233, 310; w 76 | y 788, h 50; x 4, 80, 157, 233, 310; w 76 | x igual; y +6, h −6 |

Login:

| Elemento | Mockup | WEB | Diferença |
|---|---|---|---|
| Painel de marca 390×844 (altura) | h 236 | h 252 | **+16** (faixa y 236–251 comparada; o canvas está mascarado) |
| Painel de marca 1440×1000 | 770 × 1000 | 770 × 1000 | igual |
| Rodapé do formulário 1440×1000 (y) | y 727 | y 711 | **−16**; altura do bloco do formulário 508 contra 475 (produto: SSO e divisor no mockup) |

### Regiões restantes

Na rodada F1e3 não há região divergente: 40 de 40 variantes com 0 px. As regiões medidas na F1e em Configurações 390×844 eram estas (pixels vermelhos da imagem de diferenças, claro / escuro), e foram cobertas por máscaras declaradas na F1e2:

| Faixa (y, x) na F1e | Pixels claro / escuro | O que era | Como ficou |
|---|---|---|---|
| y 20–39, x 352–366 | 56 / 57 | avatar do topo (`AS` no mockup, `A(` na WEB) | máscara `text` do avatar do topo, 390×844, nos dois lados (F1e2) |
| y 740–759, x 15–305 | 505 / 581 | linha de direitos autorais do rodapé | máscara `hide` do `footer.app-footer` da WEB, só Configurações 390×844 (F1e2). A altura da página difere por decisão (DEC-093/094) |
| y 760–779, x 133–135 | 3 / 4 | borda superior da barra inferior | igual (0 px) nas 4 variantes da F1e3; a causa não foi separada do rodapé |

Os itens 1 e 2 da barra inferior não tiveram pixel divergente na F1e.

Diferenças do shell que **estão mascaradas** (declaradas na F1e, por decisão, ver a tabela de máscaras): contagens e selos da barra lateral, texto do bloco do coletor e do usuário (o ponto de status, o círculo do avatar e o ícone de sair permanecem), subtítulo do topo (só 1440), badge do sino (só mockup), número da versão no rodapé (chip permanece), botão do Bugtracker (só mockup) e itens 3 a 5 da barra inferior. O H1 de todas as telas é igual nos dois lados (`Dispositivos`, `Usuários e permissões`, `Configurações`), nos dois viewports, e continua comparado.

## Limites conhecidos

- **Organização de referência**: o harness escolhe `Alfa Telecom (sintético)` (primeira opção que não é `Todas as organizações`) em todas as telas autenticadas. A troca grava a organização ativa na sessão do servidor; por isso a escolha é feita em todas as variantes (ver item 6 do contrato). Isto altera o subtítulo do topo (`Organização ativa: …`) em Usuários e Configurações; esse texto é diferença de conteúdo da WEB, não mascarada.
- **Conteúdo das telas autenticadas**: o elemento `[data-screen-label]` de Visão geral, Dispositivos, Usuários e permissões e Configurações está mascarado inteiro, nos dois lados (máscaras de conteúdo; Visão geral com motivo DEC-093, as demais "conteúdo difere por decisão"). A aprovação dessas telas, em 1440×1000 e 390×844, cobre o shell e as máscaras declaradas, não o conteúdo.
- **Visão geral**: habilitada em F1e3. Conteúdo mascarado (dados reais × demonstração, DEC-093); a barra de filtros e de ações faz parte do conteúdo. Fica fora do gate o que estiver dentro da máscara, inclusive a barra de ações da tela.
- **Dispositivos**: passa nas 8 variantes nesta rodada. Antes, 8 variantes ficavam em erro porque "Todas as organizações" leva a `/organizations`; a seleção da organização de referência resolveu.
- **Seletor de organização (DEC-092)**: mascarado só na WEB, com o espaço preservado. Na rodada F1d, a linha do seletor no móvel empurrava o conteúdo em 46 px. Nesta rodada, Dispositivos 390×844 passa (0 px); a geometria não foi remedida por DOM.
- **Login a 390×844 (claro)**: aprovado nesta rodada (0 px). Na rodada F1d havia +16 px de altura do painel de marca; a causa da mudança não foi medida por DOM (ver Resultados).
- **Barra inferior e item ativo (DEC-103)**: desvio declarado do mockup. A barra móvel da WEB leva só itens habilitados: Visão geral, Dispositivos, Agendamentos, Usuários (só administrador global; sem ele são 4 itens) e Configurações. O mockup mantém Topologia, Conformidade e Alertas (desabilitados na WEB). Os itens 3 a 5 diferem por decisão e estão mascarados nos dois lados; os itens 1 e 2 e a geometria da barra continuam comparados (as 4 variantes de 390×844 deram 0 px na última execução da F1f; a máscara não cobre esses itens). O destaque do item ativo também difere por decisão (em Configurações a 390×844, o mockup destaca `Topologia`, item 3, mascarado). Não há item morto na WEB: em vez de desabilitar, a barra se ajusta ao papel.
- **Login a 1440×1000**: aprovado (0 px), mas a área comparada é pequena (ver Máscaras). A diferença de altura do formulário (508 contra 475 px) não é comparada, porque o formulário está mascarado.
- **Navegação móvel**: o mockup mostra `Alertas` no lugar de `Usuários` na barra inferior, e Configurações só aparece pelo avatar. A WEB (DEC-103) mostra `Usuários` e `Configurações` na barra inferior, por isso o lado da WEB abre essas telas por ela em 390×844. O lado do mockup continua abrindo-as pela barra lateral em 1440×1000 e redimensiona a página depois (`MOBILE_BOTTOM_NAV`). Esta diferença de barra não é defeito do harness.
- **Usuários na barra da WEB depende do papel**: a barra da WEB só tem `Usuários` para o administrador global (`AppLayout.vue`, `MOBILE_KEYS`). O harness usa `WEB_STORAGE_STATE` do administrador (`admin.json`). Com outro papel, pelo código, a variante `usuarios-permissoes` 390×844 não encontraria o item na barra e falharia com a mensagem de `web.ts`. Isto é previsão a partir de `AppLayout.vue`, **não executado** nesta rodada.
- **Limite conhecido: organização ativa por sessão (F1f)**: a organização ativa fica na sessão do servidor. Todas as variantes do `compare` usam a mesma sessão do laboratório (mesmo cookie), e duas abas do mesmo usuário compartilham essa organização. Com 4 workers, na primeira execução completa da F1f, 3 de 40 variantes falharam (`usuarios-permissoes` 1440×1000 claro confortável, com a página em `/`; `usuarios-permissoes` 390×844 claro confortável e `configuracoes` 390×844 escuro confortável, com timeout de 120 s na troca de organização). Isoladas (`--workers=1 -g "<nome>"`), as três passam com 0 px, e duas execuções completas seguintes deram 40/40. Causa provável, não confirmada: escritas concorrentes da organização ativa na sessão. Mitigação aplicada (F1g): o projeto `compare` roda com `workers: 1` e `fullyParallel: false`, ao custo de tempo (~2 min). O efeito no produto (duas abas) não é coberto pelo harness; o Gerente levou o tema ao backlog de produto.
- **Determinismo do mockup**: o controle mediu **0 pixel** de diferença entre duas capturas do login (sem máscara). Esse controle não cobre as outras telas: na rodada F1e, 2 das 40 capturas do mockup mudaram de bytes entre execuções (ver Estado), sem efeito no gate. A causa não foi identificada.
- **Localização das diferenças**: as faixas de "Regiões restantes" vêm dos pixels vermelhos da imagem de diferenças do Playwright, lidos por um script de inspeção fora do repositório; são regiões, não medidas de elemento. Os números de gate são os do Playwright, que exclui antialiasing e por isso contam menos pixels que a diferença bruta.
- **Persistência da sessão**: a sessão `admin` (`.local/lab/auth/admin.json`) foi regenerada em 15:26:54 (-03:00) para esta rodada. Ela expira por inatividade; se a WEB redirecionar para `/login`, o harness falha com mensagem explícita.
- **Execuções concorrentes (corrigido na F1e2)**: as saídas são compartilhadas (`mockup/`, `mockup-baseline/`, `web/`, `diff/`, `report/`, `harness-control/`). Por isso há uma trava de arquivo `__generated__/run.lock` (ver "Trava de execução"). Antes dela, outra execução do `compare` gravou no mesmo relatório entre 15:33 e 15:40 (rodada F1e).
- **Determinismo do mockup (limite conhecido)**: 2 das 40 capturas mudaram de bytes entre execuções (ver Estado). A causa não foi investigada. O gate não é afetado: a comparação dá 0 px contra as duas versões.
- **Fixture sintética**: os controles usam imagens sintéticas (HTML em memória), não a WEB.
- Captura de página inteira, comparação de estados interativos (hover, foco, menus abertos) e telas de Login com dados diferentes do mockup não estão cobertas nesta versão.

## Arquivos

- `playwright.config.ts` (na raiz de `Tarantula-WEB`): projetos, navegador, `DYNAMIC_MASKS` (com lado e viewport), `WEB_NOT_IMPLEMENTED_SCREENS`, `workers`, `globalSetup`/`globalTeardown`.
- `tests/visual/screens.ts`: viewports, temas, densidades, telas, navegação móvel e as 40 variantes.
- `tests/visual/common.ts`: fontes, estabilização, máscaras (`applyMasks`, `maskRulesFor(tela, lado, viewport)`), comparação (`checkAgainstBaseline`), espelho do baseline, leitura de PNG, nomes de baseline.
- `tests/visual/mockup.ts`: servidor de leitura do mockup (dois arquivos, GET/HEAD, loopback) e navegação.
- `tests/visual/web.ts`: navegação e contrato da WEB, seleção da organização de referência (`selectReferenceOrganization`).
- `tests/visual/capture-mockup.spec.ts`, `compare.spec.ts`, `harness.spec.ts`: os três projetos.
- `tests/visual/report.ts`, `global-setup.ts`, `global-teardown.ts`: relatório da comparação.
- `tests/visual/run-lock.ts`: trava de execução (`__generated__/run.lock`), usada por `global-setup.ts` e `global-teardown.ts`.

O mockup original (`docs/referencias/mockups/`) é lido, nunca escrito. Não são usados `support.js` nem o runtime React/Babel do mockup no produto; o servidor só entrega o HTML e o `support.js` para a captura.
