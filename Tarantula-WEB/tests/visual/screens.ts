// Definições compartilhadas do harness de comparação visual mockup × WEB (DEC-099).
// Ferramenta de teste; não é código de produto.

export interface Viewport {
  name: string;
  width: number;
  height: number;
}

export const DESKTOP: Viewport = { name: '1440x1000', width: 1440, height: 1000 };
export const MOBILE: Viewport = { name: '390x844', width: 390, height: 844 };
export const VIEWPORTS: Viewport[] = [DESKTOP, MOBILE];

/**
 * Itens da navegação inferior do mockup no móvel (navM = NAV[0..3] + NAV[7], que é "Alertas").
 * Só vale para o lado do mockup: telas fora dela são abertas pela barra lateral em 1440×1000 e a página é redimensionada depois.
 */
export const MOBILE_BOTTOM_NAV = ['Visão geral', 'Dispositivos', 'Topologia', 'Conformidade', 'Alertas'];

/**
 * Itens da barra inferior da WEB no móvel (DEC-103): só itens habilitados. "Usuários" existe só para o
 * administrador global; sem ele a barra tem 4 itens. Só vale para o lado da WEB, que abre estas telas por esta barra em 390×844.
 */
export const WEB_MOBILE_BOTTOM_NAV = ['Visão geral', 'Dispositivos', 'Agendamentos', 'Usuários', 'Configurações'];

/** Mesmo critério do mockup (device "auto": largura < 768 px = móvel). */
export const isMobile = (vp: Viewport): boolean => vp.width < 768;

export interface Theme {
  slug: 'claro' | 'escuro';
  /** valor gravado em localStorage 'tarantula-theme' na WEB */
  webValue: 'light' | 'dark';
}
export const THEMES: Theme[] = [
  { slug: 'claro', webValue: 'light' },
  { slug: 'escuro', webValue: 'dark' },
];

export interface Density {
  slug: 'confortavel' | 'compacto';
  /** valor gravado em localStorage 'tarantula-density' na WEB */
  webValue: 'comfortable' | 'compact';
}
export const DENSITIES: Density[] = [
  { slug: 'confortavel', webValue: 'comfortable' },
  { slug: 'compacto', webValue: 'compact' },
];

export interface ScreenDef {
  /** parte do nome do arquivo */
  slug: string;
  /** valor de data-screen-label (mockup) e contrato da WEB */
  label: string;
  /** texto do item de navegação (menu lateral/inferior) */
  navLabel?: string;
  login?: boolean;
}

export const SCREENS: ScreenDef[] = [
  { slug: 'visao-geral', label: 'Visão geral', navLabel: 'Visão geral' },
  { slug: 'dispositivos', label: 'Dispositivos', navLabel: 'Dispositivos' },
  { slug: 'usuarios-permissoes', label: 'Usuários e permissões', navLabel: 'Usuários' },
  { slug: 'configuracoes', label: 'Configurações', navLabel: 'Configurações' },
  { slug: 'login', label: 'Login', login: true },
];

export interface Variant {
  screen: ScreenDef;
  viewport: Viewport;
  theme: Theme;
  density: Density;
  /** <tela>__<viewport>__<tema>__<densidade>.png */
  name: string;
}

export const VARIANTS: Variant[] = SCREENS.flatMap((screen) =>
  VIEWPORTS.flatMap((viewport) =>
    THEMES.flatMap((theme) =>
      DENSITIES.map((density) => ({
        screen,
        viewport,
        theme,
        density,
        name: `${screen.slug}__${viewport.name}__${theme.slug}__${density.slug}.png`,
      })),
    ),
  ),
);
