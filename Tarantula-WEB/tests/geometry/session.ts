// Abre o mockup e a WEB na mesma tela/variante para a auditoria de geometria (reutiliza o harness visual; não o altera).
import { test as base, type Browser, type Page } from '@playwright/test';
import { contextOptions, stabilize } from '../visual/common';
import { openMockupScreen, serveMockup } from '../visual/mockup';
import { SCREENS, VARIANTS, type Variant } from '../visual/screens';
import { openWebScreen } from '../visual/web';

export const BASE_URL = process.env.BASE_URL ?? 'http://127.0.0.1:18100';
export const STORAGE_STATE = process.env.WEB_STORAGE_STATE;

export { SCREENS, VARIANTS };
export type { Variant };

/** Servidor estático do mockup, um por worker (somente leitura, loopback). */
export const test = base.extend<object, { mockupUrl: string }>({
  mockupUrl: [
    async ({}, use) => {
      const server = await serveMockup();
      await use(server.url);
      await server.close();
    },
    { scope: 'worker' },
  ],
});
export { expect } from '@playwright/test';

export interface Opened {
  mockup: Page;
  web: Page;
  organizacao: string | null;
  close: () => Promise<void>;
}

/** Mockup e WEB prontos (fontes carregadas, animações desligadas) na tela e variante pedidas. */
export async function openBoth(browser: Browser, mockupUrl: string, variant: Variant): Promise<Opened> {
  const needsSession = !variant.screen.login;
  if (needsSession && (!STORAGE_STATE)) throw new Error('WEB_STORAGE_STATE não definido (sessão do laboratório; ver tests/geometry/README.md).');

  const mockupContext = await browser.newContext(contextOptions(variant.viewport));
  const webContext = await browser.newContext(contextOptions(variant.viewport, needsSession ? { storageState: STORAGE_STATE } : {}));
  await webContext.addInitScript(
    ({ theme, density }) => {
      window.localStorage.setItem('tarantula-theme', theme);
      window.localStorage.setItem('tarantula-density', density);
    },
    { theme: variant.theme.webValue, density: variant.density.webValue },
  );
  const mockup = await mockupContext.newPage();
  const web = await webContext.newPage();
  const close = async () => {
    await mockupContext.close();
    await webContext.close();
  };
  try {
    await openMockupScreen(mockup, mockupUrl, variant.screen, variant.viewport, variant.theme, variant.density);
    // O login do mockup deixa o relógio pausado (um quadro do canvas); sem retomá-lo, hover e foco do Playwright ficam esperando.
    if (variant.screen.login) await mockup.clock.resume();
    const organizacao = await openWebScreen(web, BASE_URL, variant.screen, variant.viewport);
    // Fontes da WEB (locais) precisam estar prontas antes de medir.
    await web.evaluate(async () => {
      await Promise.allSettled(['500 13px Manrope', '700 13px Manrope', '800 13px Manrope', '500 12px "JetBrains Mono"', '600 12px "JetBrains Mono"'].map((f) => document.fonts.load(f)));
      await document.fonts.ready;
    });
    await stabilize(mockup);
    await stabilize(web);
    return { mockup, web, organizacao, close };
  } catch (error) {
    await close();
    throw error;
  }
}
