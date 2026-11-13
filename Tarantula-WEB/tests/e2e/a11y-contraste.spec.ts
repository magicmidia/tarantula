// Acessibilidade final (07-T13): contraste calculado (WCAG 1.4.3: 4,5:1; 3:1 para texto grande) de todo texto visível, nos temas claro e escuro.
// Cálculo próprio (sem axe-core): cor do texto composta com a opacidade contra o fundo efetivo (camadas translúcidas compostas de baixo para cima).
// Fundo com imagem ou gradiente é contado como indeterminado e informado, nunca aprovado em silêncio. Item desabilitado é isento (WCAG 1.4.3).
import { expect, test } from '@playwright/test';
import { BASE_URL, STATE_ADMIN } from './playwright.config';
import { crawl } from './support/guard';
import { contrastViolations } from './support/a11y';

test.describe('controle (o cálculo acusa o texto sem contraste e aceita o correto)', () => {
  test('cinza claro sobre branco falha, preto sobre branco passa, texto translúcido compõe com o fundo, texto grande tem limite 3:1', async ({ page }) => {
    await page.setContent(`<!doctype html><html lang="pt-BR"><body style="background:#fff;margin:0">
      <p id="ruim" style="color:#bbbbbb">Texto sem contraste</p>
      <p id="bom" style="color:#000">Texto com contraste</p>
      <p id="translucido" style="color:#000;opacity:.3">Texto translúcido</p>
      <p id="grande" style="color:#8a8a8a;font-size:30px">Grande</p>
      <p id="desabilitado" style="color:#bbbbbb" disabled>Isento</p>
      <div aria-busy="true"><p style="color:#bbbbbb">Carregando</p></div>
      <div style="background-image:linear-gradient(#000,#fff)"><p>Fundo indeterminado</p></div></body></html>`);
    const { violations, undetermined } = await contrastViolations(page);
    const texts = violations.map((item) => item.text);

    expect(texts).toContain('Texto sem contraste');
    expect(texts).toContain('Texto translúcido');
    expect(texts).not.toContain('Texto com contraste');
    expect(texts, 'região aria-busy é transitória').not.toContain('Carregando');
    expect(texts).not.toContain('Grande'); // #8a8a8a sobre branco ≈ 3,4:1 passa como texto grande
    expect(undetermined).toBeGreaterThan(0);
    expect(violations.find((item) => item.text === 'Texto sem contraste')?.ratio).toBeCloseTo(1.93, 1);
  });
});

for (const theme of ['light', 'dark'] as const) {
  test.describe(`tema ${theme}`, () => {
    test.use({ storageState: STATE_ADMIN, colorScheme: theme });

    test('todo texto visível de toda página navegável tem contraste suficiente', async ({ page, context }) => {
      await context.addInitScript((value) => { try { window.localStorage.setItem('tarantula-theme', value); } catch { /* sem armazenamento */ } }, theme);
      const found = new Set<string>();
      let checked = 0;
      let undetermined = 0;
      const visited = await crawl(page, new URL(BASE_URL).origin, async (url) => {
        await page.waitForFunction(() => !document.querySelector('[aria-busy="true"]'), null, { timeout: 5_000 }).catch(() => {}); // fim do carregamento (opacidade 65%)
        await page.waitForTimeout(400); // a opacidade volta a 1 por transição de 150 ms: medir no meio dela dá contraste falso
        const result = await contrastViolations(page);
        checked += result.checked;
        undetermined += result.undetermined;
        for (const item of result.violations) found.add(`${new URL(url).pathname}: "${item.text}" ${item.ratio}:1 (mínimo ${item.need}) ${item.fg} sobre ${item.bg}`);
      });
      console.log(`[contraste ${theme}] ${visited.length} páginas, ${checked} textos medidos, ${undetermined} de fundo indeterminado, ${found.size} violações`);

      expect(await page.evaluate(() => document.documentElement.dataset.theme), 'o tema pedido não foi aplicado').toBe(theme);
      expect(checked).toBeGreaterThan(200);
      expect([...found]).toEqual([]);
    });
  });
}

for (const theme of ['light', 'dark'] as const) {
  test.describe(`tela de entrada, tema ${theme}`, () => {
    test.use({ colorScheme: theme });

    test('todo texto da tela de entrada tem contraste suficiente', async ({ page, context }) => {
      await context.addInitScript((value) => { try { window.localStorage.setItem('tarantula-theme', value); } catch { /* sem armazenamento */ } }, theme);
      await page.goto('/login');
      await page.locator('#username').waitFor();
      await page.waitForTimeout(400);
      const { violations, checked, undetermined } = await contrastViolations(page);
      console.log(`[contraste login ${theme}] ${checked} textos medidos, ${undetermined} de fundo indeterminado (imagem/gradiente), ${violations.length} violações`);

      expect(checked).toBeGreaterThan(10);
      // Exceção declarada (dívida, não permissão): dica decorativa da teia animada, #5F6E69 sobre o painel escuro (3,49:1) como no mockup aprovado;
      // trocar a cor muda o pixel do login (gate visual DEC-099). Decisão do Gerente; sem ocorrência a exceção está obsoleta e deve ser apagada.
      const KNOWN = 'mova o mouse — a teia reage';
      expect(violations.some((item) => item.text === KNOWN), 'exceção obsoleta: a dica da teia passou a ter contraste').toBe(true);
      expect(violations.filter((item) => item.text !== KNOWN).map((item) => `"${item.text}" ${item.ratio}:1 (mínimo ${item.need}) ${item.fg} sobre ${item.bg}`)).toEqual([]);
    });
  });
}
