import { expect, test } from '@playwright/test';

test('persistent shell overlay works across distinct Inertia pages', async ({ page }) => {
  let probeResponses = 0;
  let statusResponses = 0;
  page.on('response', (response) => {
    if (response.request().method() !== 'GET') return;
    const path = new URL(response.url()).pathname;
    if (path === '/probe') probeResponses++;
    if (path === '/probe/status') statusResponses++;
  });

  async function expectNextGet(path: '/probe' | '/probe/status', before: number): Promise<void> {
    const count = () => path === '/probe' ? probeResponses : statusResponses;
    await expect.poll(count).toBe(before + 1);
    expect(count() - before).toBe(1);
  }

  async function expectShellModal(): Promise<void> {
    await expect(page.locator('#probe-details')).toHaveCount(1);
    await expect.poll(() => page.evaluate(() =>
      (window as Window & { __crossPageModal?: Element }).__crossPageModal === document.getElementById('probe-details'),
    )).toBe(true);
  }

  async function expectTriggerReplaced(): Promise<void> {
    await expect.poll(() => page.evaluate(() => {
      const current = document.querySelector('[data-probe-overlay-open]');
      const previous = (window as Window & { __crossPageTrigger?: Element }).__crossPageTrigger;
      if (current && current !== previous) {
        (window as Window & { __crossPageTrigger?: Element }).__crossPageTrigger = current;
        return true;
      }
      return false;
    })).toBe(true);
  }

  async function expectOverlayOpen(): Promise<void> {
    await expect(page.locator('#probe-details')).toHaveClass(/\bopen\b/);
    await expect(page.locator('#probe-details')).toBeVisible();
    await expect(page.locator('[data-probe-overlay-open]')).toHaveAttribute('aria-expanded', 'true');
    await expect(page.locator('body > .overlay-backdrop')).toHaveCount(1);
    await expect.poll(() => page.locator('body').evaluate((body) => getComputedStyle(body).overflow)).toBe('hidden');
  }

  async function expectOverlayClosed(): Promise<void> {
    await expect(page.locator('#probe-details')).toBeHidden();
    await expect(page.locator('[data-probe-overlay-open]')).toHaveAttribute('aria-expanded', 'false');
    await expect(page.locator('body > .overlay-backdrop')).toHaveCount(0);
    await expect(page.locator('[data-probe-overlay-open]')).toBeFocused();
  }

  await page.goto('/probe');
  await page.evaluate(() => {
    const modal = document.getElementById('probe-details');
    const trigger = document.querySelector('[data-probe-overlay-open]');
    if (!modal || !trigger) throw new Error('Probe shell elements are missing');
    (window as Window & { __crossPageModal?: Element }).__crossPageModal = modal;
    (window as Window & { __crossPageTrigger?: Element }).__crossPageTrigger = trigger;
    const events = { open: 0, close: 0 };
    (window as Window & { __crossPageEvents?: typeof events }).__crossPageEvents = events;
    modal.addEventListener('open.overlay', () => events.open++);
    modal.addEventListener('close.overlay', () => events.close++);
  });

  await page.getByRole('button', { name: 'Tema escuro' }).click();
  await expect(page.locator('html')).toHaveAttribute('data-theme', 'dark');

  for (let visit = 0; visit < 2; visit++) {
    let beforeStatus = statusResponses;
    await page.getByRole('link', { name: 'Abrir status da prova' }).click();
    await expect(page.getByRole('heading', { name: 'Status de coleta' })).toBeVisible();
    await expect(page.getByRole('button', { name: 'Tema claro' })).toHaveAttribute('aria-pressed', 'true');
    await expect(page.locator('html')).toHaveAttribute('data-theme', 'dark');
    await expectNextGet('/probe/status', beforeStatus);
    await expectShellModal();
    await expectTriggerReplaced();

    const beforeProbe = probeResponses;
    await page.getByRole('link', { name: 'Voltar à conexão' }).click();
    await expect(page.getByRole('heading', { name: 'Conexão do painel' })).toBeVisible();
    await expect(page.getByRole('button', { name: 'Tema claro' })).toHaveAttribute('aria-pressed', 'true');
    await expect(page.locator('html')).toHaveAttribute('data-theme', 'dark');
    await expectNextGet('/probe', beforeProbe);
    await expectShellModal();
    await expectTriggerReplaced();
  }

  const beforeStatus = statusResponses;
  await page.getByRole('link', { name: 'Abrir status da prova' }).click();
  await expect(page.getByRole('heading', { name: 'Status de coleta' })).toBeVisible();
  await expectNextGet('/probe/status', beforeStatus);
  await expectTriggerReplaced();

  await page.getByRole('button', { name: 'Abrir detalhes da prova' }).click();
  await expectOverlayOpen();
  await expect(page.locator('#probe-details')).toBeFocused();
  await page.keyboard.press('Tab');
  await expect(page.getByRole('button', { name: 'Fechar detalhes' })).toBeFocused();
  await expect.poll(() => page.evaluate(() =>
    (window as Window & { __crossPageEvents?: { open: number } }).__crossPageEvents?.open ?? 0,
  )).toBe(1);

  const beforeProbeWithModal = probeResponses;
  await page.getByRole('link', { name: 'Voltar ao pronto com detalhes abertos' }).click();
  await expect(page.getByRole('heading', { name: 'Conexão do painel' })).toBeVisible();
  await expectNextGet('/probe', beforeProbeWithModal);
  await expectOverlayOpen();
  await expectShellModal();
  await expectTriggerReplaced();
  await expect(page.getByRole('button', { name: 'Tema claro' })).toHaveAttribute('aria-pressed', 'true');
  await expect(page.locator('html')).toHaveAttribute('data-theme', 'dark');
  await expect.poll(() => page.evaluate(() =>
    (window as Window & { __crossPageEvents?: { open: number } }).__crossPageEvents?.open ?? 0,
  )).toBe(1);

  await page.getByRole('button', { name: 'Fechar detalhes' }).click();
  await expectOverlayClosed();
  await page.getByRole('button', { name: 'Abrir detalhes da prova' }).click();
  await expectOverlayOpen();
  await expect.poll(() => page.evaluate(() =>
    (window as Window & { __crossPageEvents?: { open: number } }).__crossPageEvents?.open ?? 0,
  )).toBe(2);
  await page.getByRole('button', { name: 'Fechar detalhes' }).click();
  await expectOverlayClosed();
  await expect.poll(() => page.evaluate(() =>
    (window as Window & { __crossPageEvents?: { close: number } }).__crossPageEvents?.close ?? 0,
  )).toBe(2);

  const beforeStatusWithModal = statusResponses;
  await page.getByRole('link', { name: 'Abrir status da prova' }).click();
  await expect(page.getByRole('heading', { name: 'Status de coleta' })).toBeVisible();
  await expectNextGet('/probe/status', beforeStatusWithModal);
  await expectShellModal();
  await expectTriggerReplaced();

  await page.getByRole('button', { name: 'Abrir detalhes da prova' }).click();
  await expectOverlayOpen();
  await expect(page.locator('#probe-details')).toBeFocused();
  await expect.poll(() => page.evaluate(() =>
    (window as Window & { __crossPageEvents?: { open: number } }).__crossPageEvents?.open ?? 0,
  )).toBe(3);

  const beforeProbeFromOpenStatus = probeResponses;
  const crossPageLink = page.getByRole('link', { name: 'Voltar ao pronto com detalhes abertos' });
  await crossPageLink.click();
  await expect(page.getByRole('heading', { name: 'Conexão do painel' })).toBeVisible();
  await expectNextGet('/probe', beforeProbeFromOpenStatus);
  await expectOverlayOpen();
  await expectShellModal();
  await expectTriggerReplaced();
  await expect(page.locator('#probe-details')).toHaveAttribute('aria-modal', 'true');
  await expect(page.getByRole('button', { name: 'Abrir detalhes da prova' })).toHaveAttribute('aria-expanded', 'true');
  await expect(crossPageLink).toBeFocused();
  await expect.poll(() => page.evaluate(() =>
    (window as Window & { __crossPageEvents?: { open: number; close: number } }).__crossPageEvents?.open ?? 0,
  )).toBe(3);
  await expect.poll(() => page.evaluate(() =>
    (window as Window & { __crossPageEvents?: { open: number; close: number } }).__crossPageEvents?.close ?? 0,
  )).toBe(2);

  await page.getByRole('button', { name: 'Fechar detalhes' }).click();
  await expectOverlayClosed();
  await expect.poll(() => page.evaluate(() =>
    (window as Window & { __crossPageEvents?: { close: number } }).__crossPageEvents?.close ?? 0,
  )).toBe(3);

  await page.getByRole('button', { name: 'Abrir detalhes da prova' }).click();
  await expectOverlayOpen();
  await expect(page.locator('#probe-details')).toBeFocused();
  await expect.poll(() => page.evaluate(() =>
    (window as Window & { __crossPageEvents?: { open: number; close: number } }).__crossPageEvents?.open ?? 0,
  )).toBe(4);

  const beforeStatusFromOpenProbe = statusResponses;
  const openStatusLink = page.getByRole('link', { name: 'Abrir status com detalhes abertos' });
  await openStatusLink.click();
  await expect(page.getByRole('heading', { name: 'Status de coleta' })).toBeVisible();
  await expectNextGet('/probe/status', beforeStatusFromOpenProbe);
  await expectOverlayOpen();
  await expectShellModal();
  await expectTriggerReplaced();
  await expect(page.locator('#probe-details')).toHaveAttribute('aria-modal', 'true');
  await expect(page.getByRole('button', { name: 'Abrir detalhes da prova' })).toHaveAttribute('aria-expanded', 'true');
  await expect(openStatusLink).toBeFocused();
  await expect.poll(() => page.evaluate(() =>
    (window as Window & { __crossPageEvents?: { open: number; close: number } }).__crossPageEvents?.open ?? 0,
  )).toBe(4);
  await expect.poll(() => page.evaluate(() =>
    (window as Window & { __crossPageEvents?: { open: number; close: number } }).__crossPageEvents?.close ?? 0,
  )).toBe(3);

  await page.getByRole('button', { name: 'Fechar detalhes' }).click();
  await expectOverlayClosed();
  await expect.poll(() => page.evaluate(() =>
    (window as Window & { __crossPageEvents?: { close: number } }).__crossPageEvents?.close ?? 0,
  )).toBe(4);
});
