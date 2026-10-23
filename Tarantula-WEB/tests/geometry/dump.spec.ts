// Despeja a árvore (geometria + estilo) de uma tela do mockup e da WEB para escrever os seletores de pairs.ts.
// Uso: DUMP_SCREEN=visao-geral DUMP_VP=1440x1000 npx playwright test -c playwright.geometry.config.ts --project=dump
import fs from 'node:fs';
import path from 'node:path';
import { openBoth, test, VARIANTS } from './session';
import { DUMP_DIR } from './paths';

const screen = process.env.DUMP_SCREEN ?? 'visao-geral';
const vp = process.env.DUMP_VP ?? '1440x1000';
const theme = process.env.DUMP_THEME ?? 'claro';
const density = process.env.DUMP_DENSITY ?? 'confortavel';

const variant = VARIANTS.find((v) => v.screen.slug === screen && v.viewport.name === vp && v.theme.slug === theme && v.density.slug === density);

test(`dump ${screen} ${vp} ${theme} ${density}`, async ({ browser, mockupUrl }) => {
  if (!variant) throw new Error('variante inexistente');
  const opened = await openBoth(browser, mockupUrl, variant);
  try {
    fs.mkdirSync(DUMP_DIR, { recursive: true });
    for (const [side, page] of [['mockup', opened.mockup], ['web', opened.web]] as const) {
      const text = await page.evaluate((label) => {
        const root = document.querySelector(`[data-screen-label="${label}"]`);
        if (!root) return 'RAIZ AUSENTE';
        const lines: string[] = [];
        const walk = (el: Element, depth: number, path: string) => {
          const cs = getComputedStyle(el);
          const r = el.getBoundingClientRect();
          const own = [...el.childNodes].filter((n) => n.nodeType === 3).map((n) => (n.textContent ?? '').trim()).join(' ').trim().slice(0, 40);
          const cls = (el.getAttribute('class') ?? '').slice(0, 40);
          const st = [`f:${cs.fontWeight}/${cs.fontSize}/${cs.lineHeight}`, `c:${cs.color}`, `bg:${cs.backgroundColor}`, `p:${cs.padding}`, `r:${cs.borderRadius}`, `b:${cs.borderTopWidth}`]
            .join(' ');
          lines.push(`${'  '.repeat(depth)}${el.tagName.toLowerCase()}${cls ? '.' + cls.replace(/\s+/g, '.') : ''} [${path}] ${Math.round(r.width * 10) / 10}x${Math.round(r.height * 10) / 10}@${Math.round(r.x)},${Math.round(r.y)} ${own ? JSON.stringify(own) : ''} ${st}`);
          if (depth >= 7 || el.tagName === 'svg') return;
          [...el.children].forEach((c, i) => walk(c, depth + 1, `${path}>${i + 1}`));
        };
        walk(root, 0, '');
        return lines.join('\n');
      }, variant.screen.label);
      fs.writeFileSync(path.join(DUMP_DIR, `${screen}__${vp}__${theme}__${density}__${side}.txt`), text, 'utf8');
    }
  } finally {
    await opened.close();
  }
});
