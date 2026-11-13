// Acessibilidade final (07-T13): zoom de 200% (WCAG 1.4.4/1.4.10). 200% de 1440×1000 equivale a 720×500 px CSS com escala de pixel 2;
// o conteúdo precisa continuar sem rolagem horizontal da página e sem elemento passando da janela fora de contêiner com rolagem própria.
import { expect, test } from '@playwright/test';
import { BASE_URL, STATE_ADMIN } from './playwright.config';
import { crawl } from './support/guard';
import { overflowViolations } from './support/a11y';

test.use({ viewport: { width: 720, height: 500 }, deviceScaleFactor: 2 });

test.describe('controle (a verificação acusa o estouro plantado e aceita o contido)', () => {
  test('acusa elemento largo fora de contêiner com rolagem e aceita o mesmo dentro de um', async ({ page }) => {
    await page.setContent('<!doctype html><html lang="pt-BR"><body><main><div id="largo" style="width:1200px;height:20px;background:#ccc">x</div></main></body></html>');
    const found = (await overflowViolations(page)).join('\n');
    expect(found).toContain('a página rola na horizontal');
    expect(found).toContain('passa da janela');

    await page.setContent('<!doctype html><html lang="pt-BR"><body><main><div style="overflow-x:auto"><div style="width:1200px;height:20px;background:#ccc">x</div></div></main></body></html>');
    expect(await overflowViolations(page)).toEqual([]);

    // Conteúdo recolhido (<details>) que passa da janela quando aberto também é acusado.
    await page.setContent('<!doctype html><html lang="pt-BR"><body><main><details><summary>Legenda</summary><ul style="position:absolute;left:600px;width:280px;margin:0"><li>nota</li></ul></details></main></body></html>');
    expect((await overflowViolations(page)).join('\n')).toContain('<ul> passa da janela');
  });
});

test.describe('200% de zoom', () => {
  test('a tela de entrada reflui sem rolagem horizontal', async ({ page }) => {
    await page.goto('/login');
    await page.locator('#username').waitFor();
    expect(await page.evaluate(() => window.devicePixelRatio)).toBe(2);

    expect(await overflowViolations(page)).toEqual([]);
  });

  test.describe('páginas autenticadas', () => {
    test.use({ storageState: STATE_ADMIN });

    test('toda página navegável reflui sem rolagem horizontal nem elemento cortado', async ({ page }) => {
      const found = new Set<string>();
      const visited = await crawl(page, new URL(BASE_URL).origin, async (url) => {
        for (const item of await overflowViolations(page)) found.add(`${new URL(url).pathname}: ${item}`);
      });

      expect(visited.length).toBeGreaterThanOrEqual(8);
      expect([...found]).toEqual([]);
    });
  });
});
