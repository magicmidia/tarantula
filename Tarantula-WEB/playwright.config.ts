import { defineConfig } from '@playwright/test';

// Harness de comparação visual mockup × WEB (DEC-099). Ferramenta de teste; não é configuração de produto.
// Navegador: Microsoft Edge já instalado (channel 'msedge'). Nenhum navegador é baixado pelo harness.
// Uso: ver tests/visual/README.md.

/** Lado da comparação em que a máscara vale. */
export type MaskSide = 'both' | 'mockup' | 'web';

/**
 * 'hide': visibility:hidden no elemento e nos descendentes (a caixa some, o layout permanece).
 * 'text': só o texto some (color/fill transparentes); fundo, borda, círculo e pontos de status permanecem.
 */
export type MaskMode = 'hide' | 'text';

export interface DynamicMask {
  /** slug da tela (ver tests/visual/screens.ts) ou '*' para todas */
  screen: string;
  /** seletor CSS da área não comparada; aplicado antes da captura, sem alterar o layout */
  selector: string;
  /** lado: 'both' (mockup e WEB), 'mockup' ou 'web' (elemento que só existe de um lado) */
  side: MaskSide;
  /** nome do viewport (ver screens.ts) em que a máscara vale; omitido = todos */
  viewport?: string;
  /** modo da máscara; omitido = 'hide' */
  mode?: MaskMode;
  /** motivo declarado da máscara */
  reason: string;
}

const CONTENT_DIFFERS = 'conteúdo difere por decisão DEC-092/093/094';
const ORG_PICKER_REASON = 'DEC-092: seletor de organização inexistente no mockup (o layout da barra é preservado)';
const LOGIN_SIDE_FORM = 'conteúdo do formulário difere por decisão DEC-092/093/094 (usuário em vez de e-mail; sem SSO nem "Esqueci a senha"); botão Entrar e alternador de tema permanecem comparados';
const LOGIN_PITCH = 'texto de marca difere por decisão (copy neutra e verdadeira; sem números de demonstração); logotipo e geometria do painel permanecem comparados';
const DEMO_DATA = 'dado de demonstração do mockup (indicador de coletores/versão); a WEB não exibe esse dado';

/** Telas autenticadas que recebem o seletor de organização da barra (DEC-092). */
const AUTHENTICATED_SCREENS = ['visao-geral', 'dispositivos', 'usuarios-permissoes', 'configuracoes'];

const DESKTOP_VIEWPORT = '1440x1000';
const MOBILE_VIEWPORT = '390x844';

/** Máscara do shell: vale em todas as telas autenticadas (o login não tem barra nem topo). */
const shell = (
  selector: string,
  side: MaskSide,
  reason: string,
  options: { viewport?: string; mode?: MaskMode } = {},
): DynamicMask[] => AUTHENTICATED_SCREENS.map((screen) => ({ screen, selector, side, reason, ...options }));

// Dados de demonstração do mockup e conteúdo que difere por decisão na barra, no topo e no rodapé.
// Em todos os casos o elemento (fundo, borda, ponto, espaço, rótulo) continua comparado, salvo onde o motivo diz o contrário.
const NAV_COUNT_REASON = 'contagem ou selo do item de navegação: dado de demonstração do mockup (248, 86 %, 7) × selo "Em breve" da WEB; rótulo e ícone permanecem comparados';
const COLLECTOR_REASON = 'texto do bloco do coletor (mockup "worker-01 ativo · 3 na fila"; WEB "SERVER conectado"): conteúdo difere por decisão; ponto de status e espaço permanecem comparados';
const USER_REASON = 'iniciais, nome e papel do usuário: conta e dado de demonstração diferentes; círculo do avatar e ícone de sair permanecem comparados';
const SUBTITLE_REASON = 'subtítulo do topo (mockup "248 cadastrados · filtro: DC1", "14 usuários · 3 papéis", "Instância …"; WEB "Organização ativa: …"): conteúdo difere por decisão; o H1 permanece comparado. No móvel o subtítulo não é exibido em nenhum dos lados';
const BELL_REASON = 'badge numérico do sino no mockup ("4"): dado de demonstração, sem equivalente na WEB';
const VERSION_REASON = 'número da versão do rodapé (mockup v0.0.8; WEB v0.1.0): dado de versão diferente; o chip permanece comparado';
const BUGTRACKER_REASON = 'botão Bugtracker do rodapé: existe só no mockup (não aprovado na WEB); espaço preservado';
const TOP_AVATAR_REASON = 'iniciais do avatar do topo (mockup "AS"; WEB "A(", conta do laboratório): dado de sessão/demonstração diferente; o círculo do avatar permanece comparado';
const CONFIG_MOBILE_FOOTER_REASON = 'rodapé da WEB em Configurações 390x844: a página da WEB é curta e o rodapé entra na janela; no mockup a tela é longa e o rodapé fica fora do viewport. A altura da página difere por decisão (DEC-093/094). Só este lado e esta combinação; espaço preservado (visibility:hidden)';
const MOBILE_NAV_REASON =
  'DEC-103: itens 3 a 5 da barra inferior diferem por decisão (mockup: Topologia, Conformidade e Alertas; WEB: Agendamentos, Usuários e Configurações, que só aparece para o administrador global); destaque do item ativo difere por decisão; itens 1 e 2 e a geometria da barra permanecem comparados';

/**
 * Áreas mascaradas na captura (visibility:hidden, o layout permanece). Aplicadas só ao lado indicado em `side`.
 * O shell (barra lateral, topo, rodapé, navegação móvel) continua comparado com o gate de 0,1 %.
 * Cada máscara tem motivo declarado; o harness falha se um seletor não encontrar nenhum elemento no lado e
 * viewport em que vale (uma máscara inoperante não passa em silêncio).
 */
export const DYNAMIC_MASKS: DynamicMask[] = [
  // Visão geral: dados reais da WEB × demonstração do mockup (DEC-093). A barra de filtros e de ações da tela faz parte do conteúdo.
  { screen: 'visao-geral', selector: '[data-screen-label="Visão geral"]', side: 'both', reason: 'conteúdo da Visão geral: dados reais × demonstração (DEC-093); a barra de filtros e de ações da tela faz parte do conteúdo' },
  { screen: 'dispositivos', selector: '[data-screen-label="Dispositivos"]', side: 'both', reason: CONTENT_DIFFERS },
  { screen: 'usuarios-permissoes', selector: '[data-screen-label="Usuários e permissões"]', side: 'both', reason: CONTENT_DIFFERS },
  { screen: 'configuracoes', selector: '[data-screen-label="Configurações"]', side: 'both', reason: CONTENT_DIFFERS },
  // Seletor de organização da barra: existe só na WEB (DEC-092). A linha do seletor no móvel é mascarada sem remover o espaço.
  ...AUTHENTICATED_SCREENS.map(
    (screen): DynamicMask => ({ screen, selector: '.org-picker', side: 'web', reason: ORG_PICKER_REASON }),
  ),
  // Barra lateral (1440×1000). Contagem/selo: o elemento à direita do rótulo (mockup: 3º filho do item; WEB: .nav-badge).
  ...shell('aside nav a > span:nth-child(3)', 'mockup', NAV_COUNT_REASON, { viewport: DESKTOP_VIEWPORT }),
  ...shell('.primary-nav .nav-badge', 'web', NAV_COUNT_REASON, { viewport: DESKTOP_VIEWPORT }),
  // Bloco do coletor: só o texto (o ponto de status fica). Mockup: 1º filho do bloco de rodapé da barra.
  ...shell('aside > :last-child > :first-child', 'mockup', COLLECTOR_REASON, { viewport: DESKTOP_VIEWPORT, mode: 'text' }),
  ...shell('.sidebar-bottom .server-state > span', 'web', COLLECTOR_REASON, { viewport: DESKTOP_VIEWPORT, mode: 'text' }),
  // Bloco do usuário: avatar e nome/papel (texto). O ícone de sair (último filho) permanece.
  ...shell('aside > :last-child > :nth-child(2) > :not(:last-child)', 'mockup', USER_REASON, { viewport: DESKTOP_VIEWPORT, mode: 'text' }),
  ...shell('.sidebar .profile > :not(.logout-button)', 'web', USER_REASON, { viewport: DESKTOP_VIEWPORT, mode: 'text' }),
  // Topo: subtítulo (texto abaixo do H1), só no desktop; badge numérico do sino (só mockup).
  ...shell('header > div > div:nth-child(2)', 'mockup', SUBTITLE_REASON, { viewport: DESKTOP_VIEWPORT }),
  ...shell('.topbar-sub', 'web', SUBTITLE_REASON, { viewport: DESKTOP_VIEWPORT }),
  ...shell('header button[title="Notificações"] > span', 'mockup', BELL_REASON),
  // Rodapé da página: texto da versão dentro do chip; botão Bugtracker (só mockup).
  ...shell('footer a[title="Ver changelog"]', 'mockup', VERSION_REASON, { mode: 'text' }),
  ...shell('.footer-version', 'web', VERSION_REASON, { mode: 'text' }),
  ...shell('footer button[title="Bugtracker"]', 'mockup', BUGTRACKER_REASON),
  // Barra inferior móvel (DEC-103): itens 3 a 5 (1 e 2 e a barra permanecem comparados). Mockup: nav de modelo 1450.
  ...shell('nav[data-dc-tpl="1450"] > a:nth-child(n+3)', 'mockup', MOBILE_NAV_REASON, { viewport: MOBILE_VIEWPORT }),
  ...shell('nav.mobile-nav > a:nth-child(n+3)', 'web', MOBILE_NAV_REASON, { viewport: MOBILE_VIEWPORT }),
  // Avatar do topo (iniciais): só 390x844. Em 1440x1000 o avatar não aparece em nenhum dos lados (mockup: ausente; WEB: display none).
  ...shell('header > span', 'mockup', TOP_AVATAR_REASON, { viewport: MOBILE_VIEWPORT, mode: 'text' }),
  ...shell('button.header-avatar', 'web', TOP_AVATAR_REASON, { viewport: MOBILE_VIEWPORT, mode: 'text' }),
  // Rodapé da WEB em Configurações 390x844 (única combinação): a página da WEB é curta e o rodapé entra na janela.
  { screen: 'configuracoes', selector: 'footer.app-footer', side: 'web', viewport: MOBILE_VIEWPORT, reason: CONFIG_MOBILE_FOOTER_REASON },
  {
    screen: 'login',
    selector: '[data-screen-label="Login"] canvas',
    side: 'both',
    reason: 'canvas animado do painel de marca (teia reativa ao ponteiro; não comparável quadro a quadro)',
  },
  // Painel de marca (desktop): manchete e os três itens. Mockup: bloco com max-width 420px, filho 3 do painel.
  {
    screen: 'login',
    selector: '[data-screen-label="Login"] > :first-child > div:nth-child(3)',
    side: 'mockup',
    viewport: '1440x1000',
    reason: LOGIN_PITCH,
  },
  { screen: 'login', selector: '[data-screen-label="Login"] .login-pitch', side: 'web', viewport: '1440x1000', reason: LOGIN_PITCH },
  // Indicador "todos os coletores online" (dado de demonstração do mockup; só no desktop).
  {
    screen: 'login',
    selector: '[data-screen-label="Login"] > :first-child > :last-child > :last-child',
    side: 'mockup',
    viewport: '1440x1000',
    reason: DEMO_DATA,
  },
  // Formulário: exceto o rodapé (último filho), que permanece comparado.
  {
    screen: 'login',
    selector: '[data-screen-label="Login"] > :nth-child(2) > div > :not(:last-child)',
    side: 'mockup',
    reason: LOGIN_SIDE_FORM,
  },
  {
    screen: 'login',
    selector: '[data-screen-label="Login"] .login-side > form > :not(:last-child)',
    side: 'web',
    reason: LOGIN_SIDE_FORM,
  },
  // Rótulo de versão do rodapé do formulário (o alternador de tema permanece comparado).
  {
    screen: 'login',
    selector: '[data-screen-label="Login"] > :nth-child(2) > div > :last-child > span:first-child',
    side: 'mockup',
    reason: DEMO_DATA,
  },
  { screen: 'login', selector: '[data-screen-label="Login"] .login-meta > span', side: 'web', reason: DEMO_DATA },
];

/**
 * Telas do mockup ainda sem implementação na WEB. Suas variantes são registradas com status
 * 'ignorada' no relatório e não são comparadas. Remover a entrada quando a tela existir na WEB.
 */
export const WEB_NOT_IMPLEMENTED_SCREENS: string[] = [];

export default defineConfig({
  testDir: './tests/visual',
  outputDir: './tests/visual/__generated__/test-results',
  snapshotPathTemplate: '{testDir}/__generated__/mockup/{arg}{ext}',
  // Nunca gravar baseline automaticamente: a referência é o mockup capturado pelo projeto capture-mockup.
  updateSnapshots: 'none',
  // Paralelismo: os três projetos rodam em série (fullyParallel false). O projeto compare fixa 1 worker por causa da
  // sessão compartilhada (ver o projeto). capture-mockup e harness-control têm um único arquivo cada.
  workers: 4,
  fullyParallel: false,
  // O relatório da comparação é montado no teardown (o worker reinicia após falhas; ver report.ts).
  globalSetup: './tests/visual/global-setup.ts',
  globalTeardown: './tests/visual/global-teardown.ts',
  retries: 0,
  timeout: 120_000,
  reporter: [['list']],
  expect: {
    toHaveScreenshot: {
      maxDiffPixelRatio: 0.001,
      animations: 'disabled',
      caret: 'hide',
    },
  },
  use: {
    channel: 'msedge',
    headless: true,
    colorScheme: 'light',
    locale: 'pt-BR',
    timezoneId: 'America/Sao_Paulo',
    reducedMotion: 'reduce',
    deviceScaleFactor: 1,
  },
  projects: [
    // Captura o mockup (somente leitura, servidor em loopback). Precisa de internet para as fontes.
    { name: 'capture-mockup', testMatch: 'capture-mockup.spec.ts' },
    // Compara a WEB em BASE_URL com as capturas do mockup. Exige WEB_STORAGE_STATE para telas autenticadas.
    // Serial (1 worker): todas as variantes compartilham a sessão do laboratório, e a organização ativa fica na
    // sessão do servidor; em paralelo houve falhas por corrida (F1f). Limite conhecido no tests/visual/README.md.
    {
      name: 'compare',
      testMatch: 'compare.spec.ts',
      fullyParallel: false,
      workers: 1,
      snapshotPathTemplate: '{testDir}/__generated__/mockup-baseline/{arg}{ext}',
    },
    // Controles do próprio harness (positivo/negativo, máscara) e determinismo do mockup. Baselines em pasta separada.
    {
      name: 'harness-control',
      testMatch: 'harness.spec.ts',
      snapshotPathTemplate: '{testDir}/__generated__/harness-control/{arg}{ext}',
    },
  ],
});
