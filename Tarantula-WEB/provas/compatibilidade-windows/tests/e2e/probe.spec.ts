import { expect, test } from '@playwright/test';

test('FlyonUI overlay restores the page and survives Inertia visits without duplicates', async ({ page }) => {
  let probeResponses = 0;
  page.on('response', (response) => {
    if (new URL(response.url()).pathname === '/probe' && response.request().method() === 'GET') {
      probeResponses += 1;
    }
  });

  async function expectOneProbeResponseSince(before: number): Promise<void> {
    await expect.poll(() => probeResponses).toBe(before + 1);
    expect(probeResponses - before).toBe(1);
  }

  async function expectOverlayOpen(): Promise<void> {
    await expect(dialog).toBeVisible();
    await expect(dialog).toHaveClass(/\bopen\b/);
    await expect(page.locator('[data-probe-overlay-open]')).toHaveAttribute('aria-expanded', 'true');
    await expect(page.locator('body')).toHaveCSS('overflow', 'hidden');
    await expect(backdrops).toHaveCount(1);
  }

  async function expectOverlayClosed(): Promise<void> {
    await expect(dialog).toBeHidden();
    await expect(page.locator('[data-probe-overlay-open]')).toHaveAttribute('aria-expanded', 'false');
    await expect.poll(() => page.locator('body').evaluate((body) => body.style.overflow)).toBe('');
    await expect(backdrops).toHaveCount(0);
  }

  await page.goto('/probe?state=unavailable');
  await expect(page.getByRole('alert')).toHaveText('A prova está indisponível no momento.');
  await page.goto('/probe');
  await expect(page.getByRole('status')).toHaveAttribute('data-state', 'ready');
  const fontStatus = await page.evaluate(async () => {
    const sample = 'Ação — configuração de organização';
    const manrope = await document.fonts.load('500 16px Manrope', sample);
    const jetBrainsMono = await document.fonts.load('400 12px "JetBrains Mono"', sample);

    return {
      manropeLoaded: manrope.length > 0,
      manropeAvailable: document.fonts.check('500 16px Manrope', sample),
      jetBrainsMonoLoaded: jetBrainsMono.length > 0,
      jetBrainsMonoAvailable: document.fonts.check('400 12px "JetBrains Mono"', sample),
    };
  });
  expect(fontStatus).toEqual({
    manropeLoaded: true,
    manropeAvailable: true,
    jetBrainsMonoLoaded: true,
    jetBrainsMonoAvailable: true,
  });

  const dialog = page.getByRole('dialog', { name: 'Detalhes da prova' });
  const backdrops = page.locator('body > .overlay-backdrop');
  const openButton = page.getByRole('button', { name: 'Abrir detalhes da prova' });
  await page.evaluate(() => {
    (window as Window & { __probeDialogRef?: Element }).__probeDialogRef = document.getElementById('probe-details') ?? undefined;
    (window as Window & { __probeOpenButtonRef?: Element }).__probeOpenButtonRef = document.querySelector('[data-probe-overlay-open]') ?? undefined;
  });

  async function expectPersistentDialog(): Promise<void> {
    await expect.poll(() => page.evaluate(() =>
      (window as Window & { __probeDialogRef?: Element }).__probeDialogRef === document.getElementById('probe-details'),
    )).toBe(true);
  }

  async function expectPersistentTrigger(): Promise<void> {
    await expect.poll(() => page.evaluate(() =>
      (window as Window & { __probeOpenButtonRef?: Element }).__probeOpenButtonRef === document.querySelector('[data-probe-overlay-open]'),
    )).toBe(true);
  }

  await page.getByRole('button', { name: 'Tema escuro' }).click();
  await expect(page.locator('html')).toHaveAttribute('data-theme', 'dark');
  const beforeDarkVisit = probeResponses;
  await page.getByRole('link', { name: 'Ver estado indisponível' }).click();
  await expect(page.getByRole('status')).toHaveAttribute('data-state', 'unavailable');
  await expect(page.getByRole('button', { name: 'Tema claro' })).toHaveAttribute('aria-pressed', 'true');
  await expect(page.locator('html')).toHaveAttribute('data-theme', 'dark');
  await expectPersistentTrigger();
  await expectOneProbeResponseSince(beforeDarkVisit);
  await page.getByRole('button', { name: 'Tema claro' }).click();
  await expect(page.getByRole('button', { name: 'Tema escuro' })).toHaveAttribute('aria-pressed', 'false');
  const beforeReadyAfterTheme = probeResponses;
  await page.getByRole('link', { name: 'Voltar ao estado pronto' }).click();
  await expect(page.getByRole('status')).toHaveAttribute('data-state', 'ready');
  await expectOneProbeResponseSince(beforeReadyAfterTheme);
  await page.evaluate(() => {
    const dialog = document.getElementById('probe-details');
    if (!dialog) throw new Error('Persistent overlay not found');
    const counts = { open: 0, close: 0 };
    (window as Window & { __probeOverlayEvents?: typeof counts }).__probeOverlayEvents = counts;
    dialog.addEventListener('open.overlay', () => counts.open++);
    dialog.addEventListener('close.overlay', () => counts.close++);
  });

  await openButton.click();
  await expectOverlayOpen();
  await expect(dialog).toBeFocused();
  await page.keyboard.press('Tab');
  await expect(page.getByRole('button', { name: 'Fechar detalhes' })).toBeFocused();
  await page.getByRole('button', { name: 'Fechar detalhes' }).click();
  await expectOverlayClosed();
  await expect(openButton).toBeFocused();

  for (let visit = 0; visit < 3; visit += 1) {
    const beforeUnavailable = probeResponses;
    await page.getByRole('link', { name: 'Ver estado indisponível' }).click();
    await expect(page.getByRole('status')).toHaveAttribute('data-state', 'unavailable');
    await expect(page.getByRole('alert')).toHaveText('A prova está indisponível no momento.');
    await expectOneProbeResponseSince(beforeUnavailable);
    await expect(backdrops).toHaveCount(0);
    await expectPersistentDialog();
    await expectPersistentTrigger();

    const beforeReady = probeResponses;
    await page.getByRole('link', { name: 'Voltar ao estado pronto' }).click();
    await expect(page.getByRole('status')).toHaveAttribute('data-state', 'ready');
    await expectOneProbeResponseSince(beforeReady);
    await expect(backdrops).toHaveCount(0);
    await expectPersistentDialog();
    await expectPersistentTrigger();
  }

  await openButton.click();
  await expectOverlayOpen();

  for (let visit = 0; visit < 3; visit += 1) {
    const beforeUnavailable = probeResponses;
    await page.getByRole('link', { name: 'Ver indisponível com detalhes abertos' }).click();
    await expect(page.locator('[role="status"]')).toHaveAttribute('data-state', 'unavailable');
    await expectOneProbeResponseSince(beforeUnavailable);
    await expectOverlayOpen();
    await expectPersistentDialog();

    const beforeReady = probeResponses;
    await page.getByRole('link', { name: 'Voltar ao pronto com detalhes abertos' }).click();
    await expect(page.getByRole('status')).toHaveAttribute('data-state', 'ready');
    await expectOneProbeResponseSince(beforeReady);
    await expectOverlayOpen();
    await expectPersistentDialog();
  }

  await page.getByRole('button', { name: 'Fechar detalhes' }).click();
  await expectOverlayClosed();
  await expect(openButton).toBeFocused();
  await expect(page.locator('#probe-details')).toHaveCount(1);
  const beforeRepeatedOpen = await page.evaluate(() =>
    (window as Window & { __probeOverlayEvents?: { open: number } }).__probeOverlayEvents?.open ?? 0,
  );
  await openButton.click();
  await expectOverlayOpen();
  await expect(openButton).toHaveAttribute('aria-expanded', 'true');
  await expect.poll(() => page.evaluate(() =>
    (window as Window & { __probeOverlayEvents?: { open: number } }).__probeOverlayEvents?.open ?? 0,
  )).toBe(beforeRepeatedOpen + 1);
  await page.getByRole('button', { name: 'Fechar detalhes' }).click();
  await expectOverlayClosed();
  await expect(openButton).toHaveAttribute('aria-expanded', 'false');
  await expect(openButton).toBeFocused();
});
