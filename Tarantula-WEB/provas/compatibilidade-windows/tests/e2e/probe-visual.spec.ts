import { mkdirSync } from 'node:fs';
import { resolve } from 'node:path';
import { pathToFileURL } from 'node:url';
import { expect, test } from '@playwright/test';

test('captures the probe in both themes and viewport classes', async ({ page }) => {
  const output = 'test-results/visual';
  mkdirSync(output, { recursive: true });

  for (const viewport of [
    { name: 'desktop', width: 1440, height: 900 },
    { name: 'mobile', width: 390, height: 844 },
  ]) {
    await page.setViewportSize({ width: viewport.width, height: viewport.height });
    await page.goto('/probe?state=unavailable');
    await expect(page.getByRole('alert')).toBeVisible();
    await expect(page.locator('html')).toHaveAttribute('data-theme', 'light');
    await expect(page.getByRole('dialog', { name: 'Detalhes da prova' })).toBeHidden();
    await expect(page.locator('body > .overlay-backdrop')).toHaveCount(0);
    await expect.poll(() => page.evaluate(() => document.documentElement.scrollWidth)).toBeLessThanOrEqual(viewport.width);
    await page.screenshot({ path: `${output}/${viewport.name}-light.png`, fullPage: true });

    await page.getByRole('button', { name: 'Tema escuro' }).click();
    await expect(page.locator('html')).toHaveAttribute('data-theme', 'dark');
    await expect(page.getByRole('dialog', { name: 'Detalhes da prova' })).toBeHidden();
    await expect(page.locator('body > .overlay-backdrop')).toHaveCount(0);
    await expect.poll(() => page.evaluate(() => document.documentElement.scrollWidth)).toBeLessThanOrEqual(viewport.width);
    await page.screenshot({ path: `${output}/${viewport.name}-dark.png`, fullPage: true });
  }
});

test('captures the approved mockup as a comparison reference', async ({ page }) => {
  const output = 'test-results/visual';
  mkdirSync(output, { recursive: true });
  await page.setViewportSize({ width: 1440, height: 900 });
  const mockup = resolve('../../../docs/referencias/mockups/Tarantula App.dc.html');
  await page.goto(pathToFileURL(mockup).href);
  await expect(page.getByText('Visão geral').first()).toBeVisible();
  await page.screenshot({ path: `${output}/reference-mockup-desktop.png`, fullPage: true });
});
