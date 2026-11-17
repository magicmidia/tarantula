// Acessibilidade das telas novas da onda final (07-T18/T21, FIM-B): Configurações > Organizações (segundo fator obrigatório), Credenciais (diálogo de rotação) e
// Visão geral (card de AGENTs com o armazenamento que eles relataram). axe-core WCAG A/AA sem serious/critical, rótulos do projeto, nos dois temas.
// Dados do SERVER falso (fake-server.mjs); NÃO provam a regra do SERVER. Ferramenta de teste; não é código de produto.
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
  test.describe(`telas da onda final: administrador global, tema ${theme}`, () => {
    test.use({ storageState: STATE_ADMIN, colorScheme: theme });
    test.beforeEach(async ({ context }) => {
      await context.addInitScript((value) => { try { window.localStorage.setItem('tarantula-theme', value); } catch { /* sem armazenamento */ } }, theme);
    });

    test('Organizações: o interruptor do segundo fator tem nome, a prova tem rótulo e o envio sem prova diz o motivo sem chamar o SERVER', async ({ page }) => {
      const writes: string[] = [];
      page.on('request', (request) => { if (request.method() !== 'GET' && request.url().includes('second-factor-policy')) writes.push(request.url()); });
      await page.goto(`${BASE_URL}/settings/organizations`);
      await page.locator('main#conteudo').waitFor({ state: 'visible' });
      await expect(page.getByRole('heading', { name: 'Segundo fator obrigatório' })).toBeVisible();
      const toggle = page.getByRole('switch', { name: 'Segundo fator obrigatório na organização Organização de ensaio' });
      await expect(toggle).not.toBeChecked();
      await expect(page.getByText('2 membro(s) sem o fator')).toBeVisible();
      await expect(page.getByLabel('Código do autenticador')).toBeVisible();
      await page.waitForTimeout(400);
      expect(await blocking(page), 'axe na página').toEqual([]);
      expect(await labelViolations(page), 'rótulos na página').toEqual([]);

      await toggle.click({ force: true }); // o input fica sob a trilha estilizada do interruptor
      const alert = page.getByRole('alert').filter({ hasText: 'Digite o código de 6 dígitos do autenticador.' });
      await expect(alert, 'sem prova: o motivo aparece e o interruptor continua desligado').toBeVisible();
      await expect(toggle).toHaveAttribute('aria-describedby', /second-factor-error-/);
      await expect(toggle).not.toBeChecked();
      expect(writes, 'nada vai ao SERVER sem a prova').toEqual([]);
      expect(await blocking(page), 'axe com o erro à vista').toEqual([]);
    });

    test('Credenciais: o diálogo de rotação passa no axe e nos rótulos', async ({ page }) => {
      await page.goto(`${BASE_URL}/organizations/org-e2e/credentials`);
      await page.locator('main#conteudo').waitFor({ state: 'visible' });
      await page.getByRole('button', { name: 'Ações de Credencial de ensaio' }).click();
      await page.getByRole('menuitem', { name: 'Rotacionar segredo' }).click();
      const dialog = page.getByRole('dialog', { name: 'Rotacionar segredo' });
      await expect(dialog).toBeVisible();
      await expect(dialog.getByRole('button', { name: 'Substituir segredo' })).toBeEnabled();
      await page.waitForTimeout(400);
      expect(await blocking(page), 'axe com o diálogo aberto').toEqual([]);
      expect(await labelViolations(page), 'rótulos com o diálogo aberto').toEqual([]);
    });

    test('Visão geral: o card de AGENTs mostra o armazenamento (ok, baixo, cheio) com texto além da cor e passa no axe', async ({ page }) => {
      await page.goto(`${BASE_URL}/?active_organization=org-e2e&activity=1`);
      await page.locator('main#conteudo').waitFor({ state: 'visible' });
      const list = page.getByRole('list', { name: 'AGENTs da organização' });
      await expect(list).toBeVisible();
      await expect(list.getByText('Armazenamento: ok')).toBeVisible();
      await expect(list.getByText('Armazenamento: baixo')).toBeVisible();
      await expect(list.getByText('Armazenamento: cheio')).toBeVisible();
      await page.waitForTimeout(400);
      expect(await blocking(page), 'axe na visão geral').toEqual([]);
      expect(await labelViolations(page), 'rótulos na visão geral').toEqual([]);
    });
  });
}
