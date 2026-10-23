// Servidor de leitura e navegação do mockup de referência (DEC-099). Ferramenta de teste.
// O mockup é somente lido: o servidor serve apenas dois arquivos, por GET/HEAD, em loopback.
import crypto from 'node:crypto';
import fs from 'node:fs';
import http from 'node:http';
import path from 'node:path';
import type { AddressInfo } from 'node:net';
import { fileURLToPath } from 'node:url';
import type { Page } from '@playwright/test';
import { loadFontsAndCheck, type FontReport } from './common';
import { DESKTOP, isMobile, MOBILE_BOTTOM_NAV, type Density, type ScreenDef, type Theme, type Viewport } from './screens';

const here = path.dirname(fileURLToPath(import.meta.url));

export const MOCKUP_DIR = path.resolve(here, '../../../docs/referencias/mockups');
export const MOCKUP_FILE = 'Tarantula App.dc.html';

const SERVED: Record<string, { file: string; type: string }> = {
  [`/${MOCKUP_FILE}`]: { file: path.join(MOCKUP_DIR, MOCKUP_FILE), type: 'text/html; charset=utf-8' },
  '/support.js': { file: path.join(MOCKUP_DIR, 'support.js'), type: 'application/javascript; charset=utf-8' },
};

/** Data fixa do relógio falso (usada só para o canvas animado da tela de login). */
export const MOCKUP_FIXED_TIME = new Date('2026-10-21T12:00:00-03:00');

export function mockupSha256(): string {
  return crypto.createHash('sha256').update(fs.readFileSync(path.join(MOCKUP_DIR, MOCKUP_FILE))).digest('hex');
}

export interface MockupServer {
  url: string;
  close: () => Promise<void>;
}

export async function serveMockup(): Promise<MockupServer> {
  const server = http.createServer((req, res) => {
    if (req.method !== 'GET' && req.method !== 'HEAD') {
      res.writeHead(405, { Allow: 'GET, HEAD' }).end();
      return;
    }
    let pathname: string;
    try {
      pathname = decodeURIComponent(new URL(req.url ?? '/', 'http://127.0.0.1').pathname);
    } catch {
      res.writeHead(400).end();
      return;
    }
    const entry = SERVED[pathname];
    if (!entry) {
      res.writeHead(404).end();
      return;
    }
    res.writeHead(200, { 'Content-Type': entry.type, 'Cache-Control': 'no-store' });
    fs.createReadStream(entry.file).pipe(res);
  });
  await new Promise<void>((resolve) => server.listen(0, '127.0.0.1', resolve));
  const { port } = server.address() as AddressInfo;
  return {
    url: `http://127.0.0.1:${port}/${encodeURIComponent(MOCKUP_FILE)}`,
    close: () => new Promise<void>((resolve, reject) => server.close((err) => (err ? reject(err) : resolve()))),
  };
}

// Math.random determinístico: o canvas do login usa números aleatórios para posicionar os nós.
const SEED_RANDOM = (): void => {
  let seed = 20261021;
  Math.random = () => {
    seed = (seed * 16807) % 2147483647;
    return (seed - 1) / 2147483646;
  };
};

/**
 * Abre o mockup na tela pedida com tema e densidade definidos pelos próprios controles do mockup
 * (botões de título "Mudar para modo escuro" e "Densidade"). Retorna o estado das fontes.
 */
/**
 * Abre o mockup na tela pedida com tema e densidade definidos pelos próprios controles do mockup
 * (botões de título "Mudar para modo escuro" e "Densidade"). Retorna o estado das fontes.
 * Telas fora da navegação inferior do móvel do mockup (Login, Usuários, Configurações) são abertas pela
 * barra lateral em 1440×1000 e a página é redimensionada depois: o estado da tela é preservado.
 * Só o lado do mockup usa MOBILE_BOTTOM_NAV; a WEB abre as telas pela sua barra (WEB_MOBILE_BOTTOM_NAV, DEC-103; web.ts).
 */
export async function openMockupScreen(
  page: Page,
  url: string,
  screen: ScreenDef,
  vp: Viewport,
  theme: Theme,
  density: Density,
): Promise<FontReport[]> {
  const mobile = isMobile(vp);
  const viaDesktop = screen.login || (mobile && !MOBILE_BOTTOM_NAV.includes(screen.navLabel ?? ''));
  await page.setViewportSize(viaDesktop ? DESKTOP : vp);
  await page.addInitScript(SEED_RANDOM);
  await page.clock.install({ time: MOCKUP_FIXED_TIME });
  await page.goto(url);
  await page.locator('[data-screen-label="Visão geral"]').waitFor({ state: 'attached' });
  const fonts = await loadFontsAndCheck(page);

  if (theme.slug === 'escuro') await page.getByTitle('Mudar para modo escuro', { exact: true }).click();
  if (density.slug === 'compacto') await page.getByTitle('Densidade', { exact: true }).click();

  if (screen.login) {
    // Relógio pausado antes de montar o login: o canvas recebe exatamente um quadro, sempre igual.
    await page.clock.pauseAt(new Date(MOCKUP_FIXED_TIME.getTime() + 60_000));
    await page.getByTitle('Sair', { exact: true }).click();
    await page.locator('[data-screen-label="Login"]').waitFor({ state: 'attached' });
  } else {
    await page.locator('nav a', { hasText: screen.navLabel }).first().click();
  }

  if (viaDesktop && mobile) {
    await page.setViewportSize(vp);
    await page.waitForFunction((w) => window.innerWidth === w, vp.width);
  }
  if (screen.login) {
    // Ponteiro fora do painel do canvas: evita eventos de mouse sintéticos que alteram o desenho.
    await page.mouse.move(vp.width - 2, vp.height - 2);
    await page.waitForTimeout(300);
    await page.clock.runFor(16);
  }

  await page.locator(`[data-screen-label="${screen.label}"]`).first().waitFor({ state: 'visible' });
  return fonts;
}
