// Utilitários do harness visual (DEC-099). Ferramenta de teste; não é código de produto.
import fs from 'node:fs';
import path from 'node:path';
import { fileURLToPath } from 'node:url';
import { expect, type BrowserContextOptions, type Page, type TestInfo } from '@playwright/test';
import { DYNAMIC_MASKS, type MaskMode } from '../../playwright.config';
// Máscaras: DYNAMIC_MASKS (playwright.config.ts) com modo 'hide' (padrão) ou 'text'.
import { VARIANTS, type Viewport } from './screens';

const here = path.dirname(fileURLToPath(import.meta.url));

export const GENERATED_DIR = path.join(here, '__generated__');
export const MOCKUP_OUT_DIR = path.join(GENERATED_DIR, 'mockup');
/** Espelho das capturas do mockup com os nomes que o Playwright usa em toHaveScreenshot (ver baselineName). */
export const MOCKUP_BASELINE_DIR = path.join(GENERATED_DIR, 'mockup-baseline');
export const WEB_OUT_DIR = path.join(GENERATED_DIR, 'web');
export const DIFF_OUT_DIR = path.join(GENERATED_DIR, 'diff');
export const REPORT_DIR = path.join(GENERATED_DIR, 'report');
export const CONTROL_DIR = path.join(GENERATED_DIR, 'harness-control');

/** Limite de pixels diferentes (proporção) aceito pelo critério DEC-099. */
export const MAX_DIFF_RATIO = 0.001;

export const FONT_PROBES = {
  Manrope: ['500 16px Manrope', '600 16px Manrope', '700 16px Manrope', '800 16px Manrope'],
  'JetBrains Mono': ['400 12px "JetBrains Mono"', '500 12px "JetBrains Mono"', '600 12px "JetBrains Mono"'],
} as const;

export interface FontReport {
  family: string;
  /** document.fonts.check para todos os pesos da família */
  check: boolean;
  /** faces da família com status 'loaded' (decisivo: check() é true quando nenhuma face existe) */
  loadedFaces: number;
  ok: boolean;
}

/** Carrega as fontes e exige que as duas famílias tenham faces carregadas. Falha se não carregarem. */
export async function loadFontsAndCheck(page: Page, attempts = 10): Promise<FontReport[]> {
  const probes = Object.entries(FONT_PROBES).map(([family, list]) => ({ family, list: [...list] }));
  let report: FontReport[] = [];
  for (let i = 0; i < attempts; i++) {
    report = await page.evaluate(async (families) => {
      const all = families.flatMap((f) => f.list);
      await Promise.allSettled(all.map((p) => document.fonts.load(p)));
      await document.fonts.ready;
      const faces = [...document.fonts];
      return families.map((f) => {
        const check = f.list.every((p) => document.fonts.check(p));
        const loadedFaces = faces.filter(
          (face) => face.family.replace(/["']/g, '') === f.family && face.status === 'loaded',
        ).length;
        return { family: f.family, check, loadedFaces, ok: check && loadedFaces > 0 };
      });
    }, probes);
    if (report.every((f) => f.ok)) return report;
    await page.waitForTimeout(1000);
  }
  throw new Error(`Fontes não carregadas; a comparação seria inválida (DEC-099): ${JSON.stringify(report)}`);
}

const MOTION_OFF_CSS = '*,*::before,*::after{animation:none!important;transition:none!important;caret-color:transparent!important;scroll-behavior:auto!important}';

/** Desliga animações, remove foco, move o ponteiro para fora e espera o layout estabilizar. */
export async function stabilize(page: Page): Promise<void> {
  await page.addStyleTag({ content: MOTION_OFF_CSS });
  await page.evaluate(() => (document.activeElement as HTMLElement | null)?.blur());
  await page.mouse.move(0, 0);
  let previous = '';
  let same = 0;
  for (let i = 0; i < 50 && same < 3; i++) {
    const signature = await page.evaluate(() =>
      [document.documentElement.scrollWidth, document.documentElement.scrollHeight, document.body.innerText.length].join('x'),
    );
    same = signature === previous ? same + 1 : 0;
    previous = signature;
    await page.waitForTimeout(150);
  }
  if (same < 3) throw new Error(`Página não estabilizou (dimensões/texto variando): ${previous}`);
}

/** Opções de contexto iguais às do config, para contextos criados manualmente. */
export function contextOptions(vp: Viewport, extra: BrowserContextOptions = {}): BrowserContextOptions {
  return {
    viewport: { width: vp.width, height: vp.height },
    colorScheme: 'light',
    locale: 'pt-BR',
    timezoneId: 'America/Sao_Paulo',
    reducedMotion: 'reduce',
    deviceScaleFactor: 1,
    ...extra,
  };
}

/** Largura e altura de um PNG a partir do cabeçalho IHDR. */
export function readPngSize(file: string): { width: number; height: number } {
  const buf = fs.readFileSync(file);
  if (buf.readUInt32BE(0) !== 0x89504e47) throw new Error(`Não é PNG: ${file}`);
  return { width: buf.readUInt32BE(16), height: buf.readUInt32BE(20) };
}

export interface ParsedDiff {
  pixels: number | null;
  sizeMismatch: { expected: string; received: string } | null;
}

/** Interpreta a mensagem de falha de toHaveScreenshot (contagem de pixels ou dimensões). */
export function parseDiffMessage(message: string): ParsedDiff {
  const pixels = /(\d+) pixels? \(ratio/.exec(message);
  const size = /Expected an image (\d+px by \d+px), received (\d+px by \d+px)/.exec(message);
  return {
    pixels: pixels ? Number(pixels[1]) : null,
    sizeMismatch: size ? { expected: size[1], received: size[2] } : null,
  };
}

export interface CheckInput {
  /** nome do arquivo (ex.: visao-geral__1440x1000__claro__confortavel.png) */
  name: string;
  /** nome usado em toHaveScreenshot (padrão: baselineName(name)) */
  snapshot?: string;
  /** pasta com o baseline do mockup usada pelo snapshotPathTemplate do projeto */
  baselineDir: string;
  diffDir: string;
  /** se informado, a captura da WEB também é salva aqui */
  webDir?: string;
  fullPage?: boolean;
}

export interface CheckResult {
  name: string;
  status: 'pass' | 'fail';
  width: number;
  height: number;
  diffPixels: number | null;
  ratio: number | null;
  message: string | null;
  diffFile: string | null;
  webFile: string | null;
}

/**
 * Nome que o Playwright grava para toHaveScreenshot: caracteres fora de [a-z0-9.-] viram '-' (ex.: '_' vira '-').
 * Os PNGs do mockup mantêm o nome da especificação (<tela>__<viewport>__<tema>__<densidade>.png); o espelho usa este nome.
 */
export function baselineName(name: string): string {
  return name.replace(/[^A-Za-z0-9.]+/g, '-');
}

function findDiff(outputDir: string, snapshot: string): string | null {
  if (!fs.existsSync(outputDir)) return null;
  const base = snapshot.replace(/\.png$/, '');
  const hit = fs
    .readdirSync(outputDir, { recursive: true })
    .map(String)
    .find((entry) => entry.endsWith('-diff.png') && path.basename(entry).startsWith(base));
  return hit ? path.join(outputDir, hit) : null;
}

/**
 * Compara a página atual com o baseline do mockup usando toHaveScreenshot (gate: maxDiffPixelRatio 0.001).
 * Em falha, copia a imagem de diferenças do Playwright para diffDir e calcula a proporção a partir da
 * contagem de pixels informada pelo próprio Playwright e das dimensões do baseline.
 */
export async function checkAgainstBaseline(page: Page, testInfo: TestInfo, input: CheckInput): Promise<CheckResult> {
  const snapshot = input.snapshot ?? baselineName(input.name);
  const baseline = path.join(input.baselineDir, snapshot);
  if (!fs.existsSync(baseline)) {
    throw new Error(`Baseline ausente: ${baseline}. Rode antes --project=capture-mockup.`);
  }
  const { width, height } = readPngSize(baseline);
  const fullPage = input.fullPage ?? false;
  let webFile: string | null = null;
  if (input.webDir) {
    webFile = path.join(input.webDir, input.name);
    await page.screenshot({ path: webFile, fullPage, animations: 'disabled', caret: 'hide' });
  }
  const base = { name: input.name, width, height, webFile };
  try {
    // As máscaras já estão no DOM (applyMasks, na captura de cada lado); toHaveScreenshot não recebe máscara.
    await expect(page).toHaveScreenshot(snapshot, {
      fullPage,
      maxDiffPixelRatio: MAX_DIFF_RATIO,
      animations: 'disabled',
      caret: 'hide',
    });
    return { ...base, status: 'pass', diffPixels: 0, ratio: 0, message: null, diffFile: null };
  } catch (error) {
    // Mensagens do Playwright vêm com cores ANSI; removidas para o relatório.
    const message = (error instanceof Error ? error.message : String(error)).replace(/\u001b\[[0-9;]*m/g, '');
    const parsed = parseDiffMessage(message);
    let ratio: number | null = null;
    if (parsed.pixels !== null) ratio = parsed.pixels / (width * height);
    let diffFile: string | null = null;
    const source = findDiff(testInfo.outputDir, snapshot);
    if (source) {
      fs.mkdirSync(input.diffDir, { recursive: true });
      diffFile = path.join(input.diffDir, input.name);
      fs.copyFileSync(source, diffFile);
    }
    const reason = parsed.sizeMismatch
      ? `dimensões diferentes: esperado ${parsed.sizeMismatch.expected}, recebido ${parsed.sizeMismatch.received}`
      : parsed.pixels !== null
        ? `${parsed.pixels} pixels diferentes de ${width * height}`
        : (message.split('\n').find((l) => l.trim() !== '' && !l.includes('expect(')) ?? message.split('\n')[0]).trim();
    return { ...base, status: 'fail', diffPixels: parsed.pixels, ratio, message: reason, diffFile };
  }
}

/** Máscara resolvida para uma captura: seletor e modo ('hide' ou 'text'; ver MaskMode em playwright.config.ts). */
export interface MaskRule {
  selector: string;
  mode: MaskMode;
}

/**
 * Máscaras aplicáveis à tela, ao lado ('mockup' ou 'web') e ao viewport (DYNAMIC_MASKS em playwright.config.ts).
 * Máscara sem `viewport` vale em todos.
 */
export function maskRulesFor(screenSlug: string, side: 'mockup' | 'web', viewportName: string): MaskRule[] {
  return DYNAMIC_MASKS.filter(
    (m) =>
      (m.screen === '*' || m.screen === screenSlug) &&
      (m.side === 'both' || m.side === side) &&
      (m.viewport === undefined || m.viewport === viewportName),
  ).map((m) => ({ selector: m.selector, mode: m.mode ?? 'hide' }));
}

/**
 * Aplica as máscaras na página ANTES da captura (vale para mockup e WEB), sem alterar o layout:
 *  - 'hide': visibility:hidden no elemento e nos descendentes (a caixa some);
 *  - 'text': só o texto (color e fill transparentes); fundo, borda e pontos de status permanecem.
 * Falha se algum seletor não achar elemento, para que uma máscara que não se aplica não passe em silêncio.
 * Aceita strings (modo 'hide') por compatibilidade com os controles.
 */
export async function applyMasks(page: Page, masks: (MaskRule | string)[]): Promise<void> {
  const rules: MaskRule[] = masks.map((m) => (typeof m === 'string' ? { selector: m, mode: 'hide' } : m));
  for (const { selector } of rules) {
    const count = await page.locator(selector).count();
    if (count === 0) throw new Error(`Máscara sem elementos na página ${page.url()}: ${selector}`);
  }
  if (rules.length === 0) return;
  const css = rules
    .map(({ selector: s, mode }) =>
      mode === 'text'
        ? `:where(${s}), :where(${s}) * { color: transparent !important; -webkit-text-fill-color: transparent !important; text-shadow: none !important; }`
        : `:where(${s}), :where(${s}) * { visibility: hidden !important; }`,
    )
    .join('\n');
  await page.addStyleTag({ content: css });
}

/**
 * Copia as capturas do mockup para o espelho com os nomes do Playwright (ver baselineName).
 * Só copia se todas as 40 capturas existirem; a verificação de ausência fica no beforeAll do compare.
 * Feito no globalSetup (antes dos workers), para que workers paralelos não escrevam o mesmo arquivo.
 */
export function mirrorBaselinesIfComplete(): boolean {
  if (!VARIANTS.every((v) => fs.existsSync(path.join(MOCKUP_OUT_DIR, v.name)))) return false;
  fs.mkdirSync(MOCKUP_BASELINE_DIR, { recursive: true });
  for (const v of VARIANTS) {
    fs.copyFileSync(path.join(MOCKUP_OUT_DIR, v.name), path.join(MOCKUP_BASELINE_DIR, baselineName(v.name)));
  }
  return true;
}

export function ensureDirs(): void {
  for (const dir of [MOCKUP_OUT_DIR, WEB_OUT_DIR, DIFF_OUT_DIR, REPORT_DIR, CONTROL_DIR]) {
    fs.mkdirSync(dir, { recursive: true });
  }
}
