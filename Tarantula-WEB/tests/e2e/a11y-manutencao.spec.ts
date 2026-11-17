// Acessibilidade da tela Configurações > Manutenção (07-T17): a página, o diálogo de liberação da cerca (estado que a varredura geral não abre)
// e os dois temas. axe-core WCAG A/AA sem serious/critical, mais as verificações de rótulo do projeto. Ferramenta de teste; não é código de produto.
import { AxeBuilder } from '@axe-core/playwright';
import { expect, test, type Page } from '@playwright/test';
import { BASE_URL, STATE_ADMIN } from './playwright.config';
import { labelViolations } from './support/a11y';

async function blocking(page: Page): Promise<string[]> {
  const results = await new AxeBuilder({ page }).withTags(['wcag2a', 'wcag2aa', 'wcag21aa']).analyze();
  return results.violations.filter((v) => v.impact === 'serious' || v.impact === 'critical')
    .flatMap((v) => v.nodes.map((n) => `[${v.id}] ${v.impact} ${n.target.join(' ')} ${n.html.slice(0, 120)}`));
}

for (const theme of ['light', 'dark'] as const) {
  test.describe(`manutenção: administrador global, tema ${theme}`, () => {
    test.use({ storageState: STATE_ADMIN, colorScheme: theme });

    test('a página e o diálogo de liberação passam no axe e nos rótulos; a orientação de backup não tem botão', async ({ page, context }) => {
      await context.addInitScript((value) => { try { window.localStorage.setItem('tarantula-theme', value); } catch { /* sem armazenamento */ } }, theme);
      await page.goto(`${BASE_URL}/settings/maintenance`);
      await page.locator('main#conteudo').waitFor({ state: 'visible' });
      await expect(page.getByRole('heading', { name: 'Cerca de restauração' })).toBeVisible();
      await expect(page.getByText('Retida', { exact: true })).toBeVisible();
      await page.waitForTimeout(400); // transição de 150 ms

      expect(await blocking(page), 'axe na página').toEqual([]);
      expect(await labelViolations(page), 'rótulos na página').toEqual([]);
      await expect(page.getByRole('button', { name: /backup|restaurar|criar pacote/i })).toHaveCount(0);

      await page.getByRole('button', { name: 'Liberar a cerca…' }).click();
      const dialog = page.getByRole('dialog', { name: 'Liberar a cerca de restauração' });
      await expect(dialog).toBeVisible();
      const submit = dialog.getByRole('button', { name: 'Liberar a cerca', exact: true });
      await expect(submit, 'sem LIBERAR, observação e código o botão não habilita').toBeDisabled();
      await dialog.getByLabel('Observação para a auditoria').fill('Conferi o checklist de restauração.');
      await dialog.getByLabel('Digite LIBERAR para confirmar').fill('LIBERAR');
      await dialog.getByLabel('Código TOTP').fill('123456');
      await expect(submit).toBeEnabled();
      await page.waitForTimeout(400);

      expect(await blocking(page), 'axe com o diálogo aberto').toEqual([]);
      expect(await labelViolations(page), 'rótulos com o diálogo aberto').toEqual([]);
    });

    // 07-T18: o diálogo de ligar o modo manutenção (palavra da direção e prova da pessoa), no estado que a varredura geral não abre.
    test('o diálogo de ligar o modo manutenção passa no axe e nos rótulos e só habilita com a palavra e o código', async ({ page, context }) => {
      await context.addInitScript((value) => { try { window.localStorage.setItem('tarantula-theme', value); } catch { /* sem armazenamento */ } }, theme);
      await page.goto(`${BASE_URL}/settings/maintenance`);
      await page.locator('main#conteudo').waitFor({ state: 'visible' });
      await page.getByRole('button', { name: 'Ligar o modo manutenção…' }).click();
      const dialog = page.getByRole('dialog', { name: 'Ligar o modo manutenção' });
      await expect(dialog).toBeVisible();
      const submit = dialog.getByRole('button', { name: 'Ligar a manutenção', exact: true });
      await expect(submit, 'sem LIGAR e código o botão não habilita').toBeDisabled();
      await dialog.getByLabel('Digite LIGAR para confirmar').fill('DESLIGAR');
      await dialog.getByLabel('Código TOTP').fill('123456');
      await expect(submit, 'a palavra da outra direção não serve').toBeDisabled();
      await dialog.getByLabel('Digite LIGAR para confirmar').fill('LIGAR');
      await expect(submit).toBeEnabled();
      await page.waitForTimeout(400);

      expect(await blocking(page), 'axe com o diálogo aberto').toEqual([]);
      expect(await labelViolations(page), 'rótulos com o diálogo aberto').toEqual([]);
    });
  });
}
