// Painel "Correção automática" da política (07-T18) nos guardas de 07-T13: o painel visível, em todos os estados e diálogos, sem "em breve" nem dado do
// mockup, sem violação de rótulo e sem serious/critical do axe (claro e escuro), com o foco gerenciado nos diálogos. O SERVER falso só serve dado de ensaio:
// a regra de papel, o TOTP e o teto são do SERVER real (aqui o leitor recebe 403 só para mostrar o estado "sem permissão").
// Fica em `a11y-*.spec.ts` para entrar no `testMatch` dos guardas sem tocar na configuração.
import { AxeBuilder } from '@axe-core/playwright';
import { expect, test, type Page } from '@playwright/test';
import { STATE_ADMIN, STATE_LEITOR } from './playwright.config';
import { labelViolations } from './support/a11y';
import { collectTexts, hitsIn, inertNavigation } from './support/guard';

const POLICY_URL = '/organizations/org-e2e/compliance?policy=pol-e2e';

async function open(page: Page): Promise<void> {
  await page.goto(POLICY_URL);
  await page.getByRole('heading', { name: 'Correção automática', level: 3 }).waitFor();
  await page.waitForLoadState('networkidle', { timeout: 4_000 }).catch(() => {});
}

/** O painel inteiro limpo: marcadores, rótulos/ARIA e axe WCAG A/AA (serious/critical falham). */
async function expectClean(page: Page, where: string): Promise<void> {
  await page.waitForFunction(() => !document.querySelector('[aria-busy="true"]'), null, { timeout: 5_000 }).catch(() => {});
  await page.waitForTimeout(300);
  expect(hitsIn(await collectTexts(page), page.url()), `${where}: marcador ou dado do mockup`).toEqual([]);
  expect(await inertNavigation(page), `${where}: navegação inerte`).toEqual([]);
  expect(await labelViolations(page), `${where}: rótulos e ARIA`).toEqual([]);
  const results = await new AxeBuilder({ page }).withTags(['wcag2a', 'wcag2aa', 'wcag21aa']).analyze();
  const blocking = results.violations.filter((v) => v.impact === 'serious' || v.impact === 'critical').flatMap((v) => v.nodes.map((n) => `${v.id} ${n.target.join(' ')}`));
  expect(blocking, `${where}: axe serious/critical`).toEqual([]);
}

for (const theme of ['light', 'dark'] as const) {
  test.describe(`administrador, tema ${theme}`, () => {
    test.use({ storageState: STATE_ADMIN, colorScheme: theme });

    test.beforeEach(async ({ context }) => {
      await context.addInitScript((value) => { try { window.localStorage.setItem('tarantula-theme', value); } catch { /* sem armazenamento */ } }, theme);
    });

    test('o painel mostra a chave desligada e cada estado de autorização, com texto além da cor', async ({ page }) => {
      await open(page);
      const panel = page.getByRole('heading', { name: 'Correção automática', level: 3 }).locator('xpath=ancestor::section[1]');
      await expect(panel).toContainText('Desligada');
      await expect(panel).toContainText('A autorização não se renova sozinha');
      const list = page.getByRole('list', { name: 'Autorizações de correção automática' });
      await expect(list.getByText('Em vigor', { exact: true })).toHaveCount(2);
      await expect(list.getByText('Vencida', { exact: true })).toHaveCount(1);
      await expect(list.getByText('Revogada', { exact: true })).toHaveCount(1);
      await expect(list.getByText('Autorizador inativo', { exact: true })).toHaveCount(1); // o selo; o texto explicativo vem ao lado
      await expect(list).toContainText('nada dispara até outro administrador renovar');
      await expect(list).toContainText('Pulada: o ciclo de correção');
      await expect(list).toContainText('Offline permitido');
      await expect(list).toContainText('Fora da janela de mudança');
      // Revogada não oferece ação; vigentes e vencida oferecem renovar e revogar.
      await expect(list.getByRole('button', { name: /^Renovar/ })).toHaveCount(3);
      await expect(list.getByRole('button', { name: /^Revogar/ })).toHaveCount(3);
      await expectClean(page, `painel (${theme})`);
    });

    test('filtrar por situação pede só aquela situação ao SERVER', async ({ page }) => {
      await open(page);
      await page.getByRole('button', { name: 'Revogadas', exact: true }).click();
      const list = page.getByRole('list', { name: 'Autorizações de correção automática' });
      await expect(list.getByText('Revogada', { exact: true })).toHaveCount(1);
      await expect(list.getByText('Em vigor', { exact: true })).toHaveCount(0);
      await expect(page.getByRole('button', { name: 'Revogadas', exact: true })).toHaveAttribute('aria-pressed', 'true');
    });

    test('ligar: o diálogo leva o foco ao código, o Esc devolve o foco, o código nunca vai à URL e o painel passa a "Ligada"', async ({ page }) => {
      await open(page);
      const trigger = page.getByRole('button', { name: 'Ligar a correção automática' });
      await trigger.click();
      const dialog = page.getByRole('dialog', { name: 'Ligar a correção automática' });
      await expect(dialog.getByLabel('Código do autenticador')).toBeFocused();
      await expectClean(page, `diálogo Ligar (${theme})`);
      await page.keyboard.press('Escape');
      await expect(dialog).toHaveCount(0);
      await expect(trigger).toBeFocused();

      await trigger.click();
      await dialog.getByLabel('Código do autenticador').fill('12345');
      await dialog.getByRole('button', { name: 'Ligar a correção automática' }).click();
      // Cinco dígitos: o próprio formulário recusa antes do envio (pattern); o diálogo segue aberto, nada foi ligado e o valor não aparece em lugar nenhum.
      await expect(dialog).toBeVisible();
      expect(await dialog.getByLabel('Código do autenticador').evaluate((el) => (el as HTMLInputElement).validity.valid)).toBe(false);
      await expect(page.getByText('Correção automática ligada')).toHaveCount(0);
      await dialog.getByLabel('Código do autenticador').fill('123456');
      await dialog.getByRole('button', { name: 'Ligar a correção automática' }).click();
      await expect(dialog).toHaveCount(0);
      await expect(page.getByRole('status').filter({ hasText: 'Correção automática ligada' })).toBeVisible();
      await expect(page.getByText('Ligada', { exact: true })).toBeVisible();
      expect(page.url()).not.toContain('123456');
    });

    test('autorizar: validade só até o teto, offline porque a organização habilitou, e o botão espera o escopo completo', async ({ page }) => {
      await open(page);
      await page.getByRole('button', { name: 'Autorizar uma regra' }).click();
      const dialog = page.getByRole('dialog', { name: 'Autorizar correção automática' });
      await expect(dialog.getByLabel('Regra')).toBeFocused();
      const labels = await dialog.getByLabel('Validade').locator('option').allTextContents();
      expect(labels, 'validade acima do teto de 24 horas').toEqual(['1 hora', '4 horas', '12 horas', '24 horas']);
      await expect(dialog.getByLabel(/Permitir executar enquanto o AGENT/)).toBeVisible();
      await dialog.getByLabel('Onde vale').selectOption('site');
      await expect(dialog.getByRole('button', { name: 'Autorizar', exact: true })).toBeDisabled();
      await expect(dialog).toContainText('Informe o identificador do site');
      await expectClean(page, `diálogo Autorizar (${theme})`);
      await dialog.getByLabel(/Identificador do site/).fill('site-e2e');
      await expect(dialog.getByRole('button', { name: 'Autorizar', exact: true })).toBeEnabled();
      await page.keyboard.press('Escape');
      await expect(dialog).toHaveCount(0);
    });

    test('renovar e revogar: os diálogos dizem o limite, passam nos guardas e devolvem o foco', async ({ page }) => {
      await open(page);
      const renew = page.getByRole('button', { name: /^Renovar a autorização de r1 \(Toda a organização\)/ });
      await renew.click();
      const dialog = page.getByRole('dialog', { name: 'Renovar autorização' });
      await expect(dialog.getByLabel('Regra')).toBeDisabled();
      await expectClean(page, `diálogo Renovar (${theme})`);
      await page.keyboard.press('Escape');
      await expect(renew).toBeFocused();

      const revoke = page.getByRole('button', { name: /^Revogar a autorização de r1 \(Toda a organização\)/ });
      await revoke.click();
      const confirm = page.getByRole('dialog', { name: 'Revogar autorização' });
      await expect(confirm).toContainText('ainda não foram entregues ao AGENT');
      await expect(confirm).toContainText('só a validade o limita');
      await expectClean(page, `diálogo Revogar (${theme})`);
      await page.keyboard.press('Escape');
      await expect(revoke).toBeFocused();
    });
  });
}

test.describe('leitor (o SERVER nega: 403)', () => {
  test.use({ storageState: STATE_LEITOR });

  test('o painel mostra "sem permissão" na chave e na lista, sem lista vazia nem ação', async ({ page }) => {
    await open(page);
    await expect(page.getByText('Sem permissão para a chave da organização')).toBeVisible();
    await expect(page.getByText('Sem permissão para as autorizações')).toBeVisible();
    await expect(page.getByRole('list', { name: 'Autorizações de correção automática' })).toHaveCount(0);
    await expect(page.getByRole('button', { name: /Autorizar uma regra|Ligar a correção automática/ })).toHaveCount(0);
    await expectClean(page, 'leitor');
  });
});
