// Comparação WEB × mockup (projeto compare, DEC-099). Ferramenta de teste; não é código de produto.
import fs from 'node:fs';
import path from 'node:path';
import { expect, test } from '@playwright/test';
import { WEB_NOT_IMPLEMENTED_SCREENS } from '../../playwright.config';
import {
  applyMasks,
  baselineName,
  checkAgainstBaseline,
  contextOptions,
  DIFF_OUT_DIR,
  ensureDirs,
  loadFontsAndCheck,
  MAX_DIFF_RATIO,
  MOCKUP_BASELINE_DIR,
  MOCKUP_OUT_DIR,
  maskRulesFor,
  stabilize,
  WEB_OUT_DIR,
  type CheckResult,
  type FontReport,
} from './common';
import { appendRecord, type Row } from './report';
import { openWebScreen, WEB_LOGIN_PATH } from './web';
import { VARIANTS, type Variant } from './screens';

const BASE_URL = process.env.BASE_URL ?? 'http://127.0.0.1:8000';
const STORAGE_STATE = process.env.WEB_STORAGE_STATE;

function rowFor(
  variant: Variant,
  status: Row['status'],
  result: CheckResult | null,
  observacao: string | null,
  fontes: FontReport[] | null,
  organizacao: string | null,
): Row {
  return {
    kind: 'row',
    tela: variant.screen.slug,
    viewport: variant.viewport.name,
    tema: variant.theme.slug,
    densidade: variant.density.slug,
    arquivo: variant.name,
    organizacaoReferencia: organizacao,
    status,
    pixelsDiferentes: result?.diffPixels ?? null,
    totalPixels: result ? result.width * result.height : null,
    percentualDiferente: result?.ratio == null ? null : Number((result.ratio * 100).toFixed(4)),
    observacao: observacao ?? result?.message ?? null,
    diffArquivo: result?.diffFile ?? null,
    webArquivo: result?.webFile ?? null,
    fontes,
  };
}

/** Só verificações de leitura (o espelho do baseline é feito no globalSetup, ver global-setup.ts). */
async function preflight(): Promise<void> {
  ensureDirs();
  const missing = VARIANTS.filter((v) => !fs.existsSync(path.join(MOCKUP_OUT_DIR, v.name))).map((v) => v.name);
  if (missing.length > 0) {
    throw new Error(`Capturas do mockup ausentes (rode antes --project=capture-mockup): ${missing.join(', ')}`);
  }
  const missingMirror = VARIANTS.filter((v) => !fs.existsSync(path.join(MOCKUP_BASELINE_DIR, baselineName(v.name)))).length;
  if (missingMirror > 0) throw new Error(`Espelho do baseline incompleto em ${MOCKUP_BASELINE_DIR} (${missingMirror} ausentes)`);
  const needsSession = VARIANTS.some((v) => !v.screen.login && !WEB_NOT_IMPLEMENTED_SCREENS.includes(v.screen.slug));
  if (needsSession && (!STORAGE_STATE || !fs.existsSync(STORAGE_STATE))) {
    throw new Error(
      STORAGE_STATE
        ? `WEB_STORAGE_STATE aponta para arquivo inexistente: ${STORAGE_STATE}. O laboratório (.local/lab) deve gerar a sessão.`
        : 'WEB_STORAGE_STATE não definido. Telas autenticadas precisam de uma sessão de laboratório (.local/lab); ver tests/visual/README.md.',
    );
  }
  try {
    await fetch(new URL(WEB_LOGIN_PATH, BASE_URL), { signal: AbortSignal.timeout(5_000) });
  } catch (error) {
    throw new Error(`WEB indisponível em BASE_URL=${BASE_URL}: ${error instanceof Error ? error.message : String(error)}`);
  }
}

test.describe('comparação WEB × mockup', () => {
  test.beforeAll(async () => {
    try {
      await preflight();
    } catch (error) {
      appendRecord({ kind: 'prep', mensagem: error instanceof Error ? error.message : String(error) });
      throw error;
    }
  });

  for (const variant of VARIANTS) {
    test(variant.name, async ({ browser }, testInfo) => {
      if (WEB_NOT_IMPLEMENTED_SCREENS.includes(variant.screen.slug)) {
        appendRecord(rowFor(variant, 'ignorada', null, 'ignorada: tela não implementada', null, null));
        test.skip(true, 'ignorada: tela não implementada na WEB (WEB_NOT_IMPLEMENTED_SCREENS)');
        return;
      }
      const context = await browser.newContext(
        contextOptions(variant.viewport, variant.screen.login || !STORAGE_STATE ? {} : { storageState: STORAGE_STATE }),
      );
      await context.addInitScript(
        ({ theme, density }) => {
          window.localStorage.setItem('tarantula-theme', theme);
          window.localStorage.setItem('tarantula-density', density);
        },
        { theme: variant.theme.webValue, density: variant.density.webValue },
      );
      const page = await context.newPage();
      let fonts: FontReport[] | null = null;
      let organizacao: string | null = null;
      let recorded = false;
      try {
        organizacao = await openWebScreen(page, BASE_URL, variant.screen, variant.viewport);
        fonts = await loadFontsAndCheck(page);
        await stabilize(page);
        // Máscaras na captura da WEB (as do lado 'web' e as 'both'; ver capture-mockup.spec.ts).
        await applyMasks(page, maskRulesFor(variant.screen.slug, 'web', variant.viewport.name));
        const result = await checkAgainstBaseline(page, testInfo, {
          name: variant.name,
          snapshot: baselineName(variant.name),
          baselineDir: MOCKUP_BASELINE_DIR,
          diffDir: DIFF_OUT_DIR,
          webDir: WEB_OUT_DIR,
          fullPage: false,
        });
        appendRecord(rowFor(variant, result.status, result, null, fonts, organizacao));
        recorded = true;
        const pct = result.ratio === null ? 'n/a' : `${(result.ratio * 100).toFixed(4)}%`;
        expect(result.status, `divergência ${pct} (limite ${(MAX_DIFF_RATIO * 100).toFixed(1)}%): ${result.message ?? ''}`).toBe('pass');
      } catch (error) {
        if (!recorded) {
          const message = error instanceof Error ? error.message.split('\n')[0] : String(error);
          appendRecord(rowFor(variant, 'erro', null, message, fonts, organizacao));
        }
        throw error;
      } finally {
        await context.close();
      }
    });
  }
});
