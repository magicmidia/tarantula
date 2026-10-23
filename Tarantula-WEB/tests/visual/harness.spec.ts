// Controles do próprio harness (projeto harness-control, DEC-099). Ferramenta de teste; não é código de produto.
import fs from 'node:fs';
import path from 'node:path';
import { expect, test, type Page } from '@playwright/test';
import { applyMasks, checkAgainstBaseline, CONTROL_DIR, contextOptions, DIFF_OUT_DIR, ensureDirs, parseDiffMessage, MAX_DIFF_RATIO, stabilize } from './common';
import { openMockupScreen, serveMockup, type MockupServer } from './mockup';
import { DESKTOP, DENSITIES, SCREENS, THEMES } from './screens';

// Máscara (controle): a área [data-screen-label="Teste"] (300×180) é mascarada; o bloco 10×10 fora dela (y=190) não.
const MASK_SELECTOR = '[data-screen-label="Teste"]';
const MASK_BASE =
  '<body style="margin:0;background:#FFFFFF"><div data-screen-label="Teste" style="position:relative;width:300px;height:180px;background:#0E9F8E">' +
  '<div style="position:absolute;left:100px;top:50px;width:50px;height:50px;background:#000000"></div></div>';
const MASK_INSIDE_CHANGE =
  '<body style="margin:0;background:#FFFFFF"><div data-screen-label="Teste" style="position:relative;width:300px;height:180px;background:#0E9F8E">' +
  '<div style="position:absolute;left:100px;top:50px;width:50px;height:50px;background:#DC4A4A"></div>' +
  '<div style="position:absolute;left:0;top:0;width:20px;height:20px;background:#3B9FE0"></div></div>';
const MASK_OUTSIDE_CHANGE =
  MASK_BASE + '<div style="position:absolute;left:0;top:190px;width:10px;height:10px;background:#DC4A4A"></div></body>';

// Duas imagens sintéticas de 300×200: a segunda tem um bloco 10×10 (100 pixels) de cor diferente.
const CONTENT_A = '<body style="margin:0;background:#FFFFFF"><div style="width:300px;height:200px;background:#0E9F8E"></div></body>';
const CONTENT_B =
  '<body style="margin:0;background:#FFFFFF"><div style="width:300px;height:200px;background:#0E9F8E"></div>' +
  '<div style="position:absolute;left:0;top:0;width:10px;height:10px;background:#DC4A4A"></div></body>';
const CONTROL_VP = { name: '300x200', width: 300, height: 200 };
const DIFFERING_PIXELS = 100;

test.describe('controles do harness', () => {
  test.beforeAll(() => ensureDirs());

  test('controle positivo: imagens idênticas são aprovadas', async ({ page }, testInfo) => {
    await page.setViewportSize({ width: CONTROL_VP.width, height: CONTROL_VP.height });
    await page.setContent(CONTENT_A);
    await page.screenshot({ path: path.join(CONTROL_DIR, 'control-positive.png'), fullPage: false });
    const result = await checkAgainstBaseline(page, testInfo, {
      name: 'control-positive.png',
      baselineDir: CONTROL_DIR,
      diffDir: DIFF_OUT_DIR,
      fullPage: false,
    });
    expect(result.status, result.message ?? '').toBe('pass');
    expect(result.diffFile).toBeNull();
  });

  test('controle negativo: imagens diferentes são reprovadas com a contagem correta', async ({ page }, testInfo) => {
    await page.setViewportSize({ width: CONTROL_VP.width, height: CONTROL_VP.height });
    await page.setContent(CONTENT_A);
    await page.screenshot({ path: path.join(CONTROL_DIR, 'control-negative.png'), fullPage: false });
    await page.setContent(CONTENT_B);
    const result = await checkAgainstBaseline(page, testInfo, {
      name: 'control-negative.png',
      baselineDir: CONTROL_DIR,
      diffDir: DIFF_OUT_DIR,
      fullPage: false,
    });
    expect(result.status).toBe('fail');
    expect(result.diffPixels).toBe(DIFFERING_PIXELS);
    expect(result.ratio).toBeCloseTo(DIFFERING_PIXELS / (300 * 200), 6);
    expect(result.ratio!).toBeGreaterThan(MAX_DIFF_RATIO);
    expect(result.diffFile, 'imagem de diferenças copiada').not.toBeNull();
    expect(fs.existsSync(result.diffFile!)).toBe(true);
  });

  test('interpretação da mensagem de falha: contagem e dimensões', () => {
    expect(parseDiffMessage('x\n  100 pixels (ratio 0.00 of all image pixels) are different.')).toEqual({
      pixels: 100,
      sizeMismatch: null,
    });
    expect(parseDiffMessage('Expected an image 1440px by 1000px, received 1440px by 1100px.')).toEqual({
      pixels: null,
      sizeMismatch: { expected: '1440px by 1000px', received: '1440px by 1100px' },
    });
  });

  // Máscara: a linha de base é capturada com a máscara aplicada, como no mockup e na WEB (applyMasks, na captura).
  async function captureMaskedBaseline(page: Page, name: string): Promise<void> {
    await page.setContent(MASK_BASE);
    await applyMasks(page, [MASK_SELECTOR]);
    await page.screenshot({ path: path.join(CONTROL_DIR, name), fullPage: false, animations: 'disabled', caret: 'hide' });
  }

  test('máscara: diferença apenas dentro da área mascarada é aprovada', async ({ page }, testInfo) => {
    await page.setViewportSize({ width: CONTROL_VP.width, height: CONTROL_VP.height });
    await captureMaskedBaseline(page, 'control-masked-inside.png');
    await page.setContent(MASK_INSIDE_CHANGE);
    await applyMasks(page, [MASK_SELECTOR]);
    const result = await checkAgainstBaseline(page, testInfo, {
      name: 'control-masked-inside.png',
      baselineDir: CONTROL_DIR,
      diffDir: DIFF_OUT_DIR,
      fullPage: false,
    });
    expect(result.status, result.message ?? '').toBe('pass');
    expect(result.diffFile).toBeNull();
  });

  test('máscara: diferença fora da área mascarada é reprovada', async ({ page }, testInfo) => {
    await page.setViewportSize({ width: CONTROL_VP.width, height: CONTROL_VP.height });
    await captureMaskedBaseline(page, 'control-masked-outside.png');
    await page.setContent(MASK_OUTSIDE_CHANGE);
    await applyMasks(page, [MASK_SELECTOR]);
    const result = await checkAgainstBaseline(page, testInfo, {
      name: 'control-masked-outside.png',
      baselineDir: CONTROL_DIR,
      diffDir: DIFF_OUT_DIR,
      fullPage: false,
    });
    expect(result.status).toBe('fail');
    expect(result.diffPixels).toBe(DIFFERING_PIXELS);
  });

  // Máscara de texto ('text'): o glifo some, mas o bloco vizinho (ponto de status, com fundo) continua comparado.
  const TEXT_MASK = [{ selector: '[data-screen-label="Teste"] .txt', mode: 'text' as const }];
  const TEXT_BASE =
    '<body style="margin:0;background:#FFFFFF"><div data-screen-label="Teste" style="position:relative;width:300px;height:180px;background:#0E9F8E">' +
    '<div class="txt" style="position:absolute;left:20px;top:20px;font:700 40px sans-serif;color:#000000">Aa</div>' +
    '<div class="dot" style="position:absolute;left:200px;top:100px;width:10px;height:10px;background:#3B9FE0"></div></div></body>';

  test('máscara de texto: troca do texto dentro da área é aprovada e o ponto vizinho permanece', async ({ page }, testInfo) => {
    await page.setViewportSize({ width: CONTROL_VP.width, height: CONTROL_VP.height });
    await page.setContent(TEXT_BASE);
    await applyMasks(page, TEXT_MASK);
    await page.screenshot({ path: path.join(CONTROL_DIR, 'control-text-masked.png'), fullPage: false, animations: 'disabled', caret: 'hide' });
    await page.setContent(TEXT_BASE.replace('>Aa<', '>Zz<'));
    await applyMasks(page, TEXT_MASK);
    const result = await checkAgainstBaseline(page, testInfo, {
      name: 'control-text-masked.png',
      baselineDir: CONTROL_DIR,
      diffDir: DIFF_OUT_DIR,
      fullPage: false,
    });
    expect(result.status, result.message ?? '').toBe('pass');
    expect(result.diffFile).toBeNull();
  });

  test('máscara de texto: troca do ponto de status (fora do texto) é reprovada', async ({ page }, testInfo) => {
    await page.setViewportSize({ width: CONTROL_VP.width, height: CONTROL_VP.height });
    await page.setContent(TEXT_BASE);
    await applyMasks(page, TEXT_MASK);
    await page.screenshot({ path: path.join(CONTROL_DIR, 'control-text-dot.png'), fullPage: false, animations: 'disabled', caret: 'hide' });
    await page.setContent(TEXT_BASE.replace('background:#3B9FE0', 'background:#DC4A4A'));
    await applyMasks(page, TEXT_MASK);
    const result = await checkAgainstBaseline(page, testInfo, {
      name: 'control-text-dot.png',
      baselineDir: CONTROL_DIR,
      diffDir: DIFF_OUT_DIR,
      fullPage: false,
    });
    expect(result.status).toBe('fail');
    expect(result.diffPixels).toBe(100);
  });

  test('determinismo do mockup: login capturado duas vezes fica dentro do limite', async ({ browser }, testInfo) => {
    const server: MockupServer = await serveMockup();
    const login = SCREENS.find((s) => s.login)!;
    try {
      const first = await browser.newContext(contextOptions(DESKTOP));
      const pageA = await first.newPage();
      await openMockupScreen(pageA, server.url, login, DESKTOP, THEMES[0], DENSITIES[0]);
      await stabilize(pageA);
      await pageA.screenshot({ path: path.join(CONTROL_DIR, 'control-mockup-login.png'), animations: 'disabled', caret: 'hide' });
      await first.close();

      const second = await browser.newContext(contextOptions(DESKTOP));
      const pageB = await second.newPage();
      await openMockupScreen(pageB, server.url, login, DESKTOP, THEMES[0], DENSITIES[0]);
      await stabilize(pageB);
      const result = await checkAgainstBaseline(pageB, testInfo, {
        name: 'control-mockup-login.png',
        baselineDir: CONTROL_DIR,
        diffDir: DIFF_OUT_DIR,
        fullPage: false,
      });
      await second.close();
      // Registro: o canvas animado do login pode variar um pouco entre execuções (ver tests/visual/README.md).
      expect(result.ratio ?? 1, result.message ?? '').toBeLessThanOrEqual(MAX_DIFF_RATIO);
      console.log(`determinismo do login do mockup: ${result.status}, proporção ${result.ratio}, pixels ${result.diffPixels}`);
    } finally {
      await server.close();
    }
  });
});
