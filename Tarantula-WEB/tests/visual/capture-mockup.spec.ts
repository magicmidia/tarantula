// Captura de referência do mockup (projeto capture-mockup). Ferramenta de teste; não é código de produto.
import fs from 'node:fs';
import path from 'node:path';
import { test } from '@playwright/test';
import { DYNAMIC_MASKS, WEB_NOT_IMPLEMENTED_SCREENS } from '../../playwright.config';
import { applyMasks, ensureDirs, maskRulesFor, MOCKUP_OUT_DIR, stabilize, type FontReport, type MaskRule } from './common';
import { MOCKUP_FILE, mockupSha256, openMockupScreen, serveMockup, type MockupServer } from './mockup';
import { VARIANTS } from './screens';

interface CaptureRecord {
  file: string;
  screen: string;
  viewport: string;
  theme: string;
  density: string;
  bytes: number;
  /** seletores aplicados antes da captura (conteúdo da área principal fica oculto, layout preservado) */
  mascaras: MaskRule[];
  fonts: FontReport[];
}

test.describe('captura do mockup (referência DEC-099)', () => {
  let server: MockupServer;
  let userAgent = 'desconhecido';
  const captures: CaptureRecord[] = [];

  test.beforeAll(async () => {
    ensureDirs();
    server = await serveMockup();
  });

  test.afterAll(async () => {
    await server.close();
    // Mescla com o manifesto anterior: execuções parciais (-g) não apagam capturas já registradas.
    const manifestFile = path.join(MOCKUP_OUT_DIR, 'manifest.json');
    const previous: { captures?: CaptureRecord[] } = fs.existsSync(manifestFile)
      ? JSON.parse(fs.readFileSync(manifestFile, 'utf8'))
      : {};
    const merged = new Map((previous.captures ?? []).map((c) => [c.file, c]));
    for (const capture of captures) merged.set(capture.file, capture);
    const manifest = {
      generatedAt: new Date().toISOString(),
      source: `docs/referencias/mockups/${MOCKUP_FILE}`,
      sourceSha256: mockupSha256(),
      browser: { channel: 'msedge', userAgent },
      server: 'http://127.0.0.1 (porta efêmera, somente GET/HEAD, dois arquivos)',
      fullPage: false,
      conteudoMascarado: true,
      descricaoMascara:
        'Máscaras (DYNAMIC_MASKS; campos side: both | mockup | web; mode: hide (visibility:hidden) | text (só o texto)) ocultam conteúdo, layout preservado. ' +
        'Permanecem comparados: shell (barra lateral, topo, rodapé, navegação móvel), o logotipo e a geometria do painel de login e o botão/alternador do formulário. ' +
        'Motivos declarados em cada máscara (DEC-092/093/094 e dados de demonstração do mockup).',
      mascaras: DYNAMIC_MASKS,
      telasNaoImplementadasNaWeb: WEB_NOT_IMPLEMENTED_SCREENS,
      captures: VARIANTS.filter((v) => merged.has(v.name)).map((v) => merged.get(v.name)),
    };
    fs.writeFileSync(manifestFile, JSON.stringify(manifest, null, 2), 'utf8');
  });

  for (const variant of VARIANTS) {
    test(variant.name, async ({ page }) => {
      const fonts = await openMockupScreen(page, server.url, variant.screen, variant.viewport, variant.theme, variant.density);
      await stabilize(page);
      if (userAgent === 'desconhecido') {
        userAgent = await page.evaluate(() => navigator.userAgent);
      }
      const mascaras = maskRulesFor(variant.screen.slug, 'mockup', variant.viewport.name);
      await applyMasks(page, mascaras);
      const file = path.join(MOCKUP_OUT_DIR, variant.name);
      await page.screenshot({ path: file, fullPage: false, animations: 'disabled', caret: 'hide' });
      captures.push({
        file: variant.name,
        screen: variant.screen.slug,
        viewport: variant.viewport.name,
        theme: variant.theme.slug,
        density: variant.density.slug,
        bytes: fs.statSync(file).size,
        mascaras,
        fonts,
      });
    });
  }
});
