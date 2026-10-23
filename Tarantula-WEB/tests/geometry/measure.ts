// Medição de geometria e estilo: resolução de seletores e leitura de getBoundingClientRect/getComputedStyle dentro da página,
// mais a comparação (tolerância ±0,5 px em medidas; igualdade exata em fonte e cor). Ferramenta de teste.
import type { Page } from '@playwright/test';

/** Seletor de um elemento dentro da raiz da tela: CSS simples ou objeto (ver resolve na página). */
export type Sel = string | SelObj;
export interface SelObj {
  /** CSS aplicado dentro da base (`:scope > …` funciona). */
  css: string;
  /** só elementos cujo texto próprio (nós de texto diretos, aparado) é exatamente este */
  own?: string;
  /** índice entre os candidatos (padrão 0) */
  nth?: number;
  /** resolve o elemento base primeiro (padrão: a raiz da tela) */
  in?: Sel;
  /** sobe N pais depois de achar */
  up?: number;
  /** mede o pseudo-elemento ('::before', '::after') do elemento achado (largura/altura vêm do estilo computado) */
  pseudo?: '::before' | '::after';
}

export type Group = 'box' | 'width' | 'height' | 'grid' | 'padding' | 'margin' | 'gap' | 'border' | 'font' | 'text' | 'color' | 'bg' | 'shadow' | 'opacity' | 'outline' | 'layout';

/** Propriedades de cada grupo e como se comparam: 'px' ±0,5; 'num' ±0,01 por token; 'exact' texto idêntico. */
export const GROUP_PROPS: Record<Group, { prop: string; kind: 'px' | 'num' | 'exact' }[]> = {
  box: [{ prop: 'width', kind: 'px' }, { prop: 'height', kind: 'px' }],
  width: [{ prop: 'width', kind: 'px' }],
  height: [{ prop: 'height', kind: 'px' }],
  grid: [{ prop: 'grid-template-columns', kind: 'px' }],
  padding: [{ prop: 'padding', kind: 'px' }],
  margin: [{ prop: 'margin', kind: 'px' }],
  gap: [{ prop: 'gap', kind: 'px' }],
  border: [{ prop: 'border-width', kind: 'px' }, { prop: 'border-style', kind: 'exact' }, { prop: 'border-color', kind: 'exact' }, { prop: 'border-radius', kind: 'px' }],
  font: [
    { prop: 'font-family', kind: 'exact' }, { prop: 'font-size', kind: 'exact' }, { prop: 'font-weight', kind: 'exact' },
    { prop: 'line-height', kind: 'num' }, { prop: 'letter-spacing', kind: 'num' },
  ],
  text: [{ prop: 'text-transform', kind: 'exact' }, { prop: 'text-align', kind: 'exact' }, { prop: 'font-variant-numeric', kind: 'exact' }],
  color: [{ prop: 'color', kind: 'exact' }],
  bg: [{ prop: 'background-color', kind: 'exact' }],
  shadow: [{ prop: 'box-shadow', kind: 'exact' }],
  opacity: [{ prop: 'opacity', kind: 'num' }],
  outline: [{ prop: 'outline-width', kind: 'px' }, { prop: 'outline-style', kind: 'exact' }, { prop: 'outline-color', kind: 'exact' }, { prop: 'outline-offset', kind: 'px' }],
  layout: [{ prop: 'display', kind: 'exact' }, { prop: 'flex-direction', kind: 'exact' }, { prop: 'align-items', kind: 'exact' }, { prop: 'justify-content', kind: 'exact' }],
};

const KIND = new Map(Object.values(GROUP_PROPS).flat().map((p) => [p.prop, p.kind]));
export const kindOf = (prop: string): 'px' | 'num' | 'exact' => KIND.get(prop.split(':')[0]) ?? 'exact';

export type Values = Record<string, string>;
export interface Measured {
  found: boolean;
  values: Values;
}

export interface MeasureRequest {
  id: string;
  sel: Sel;
  groups: Group[];
}

/**
 * Resolve cada seletor a partir da raiz da tela (rootLabel vazio = documento), marca o elemento com data-geo-ids
 * (para hover/foco depois) e mede. Tudo roda na página; a função é serializada pelo Playwright e não referencia nada de fora.
 */
export async function measureAll(page: Page, rootLabel: string, requests: MeasureRequest[]): Promise<Record<string, Measured>> {
  return page.evaluate(
    ({ rootLabel: label, requests: reqs }) => {
      const root = label ? document.querySelector(`[data-screen-label="${label}"]`) : document.documentElement;
      const own = (e: Element) => [...e.childNodes].filter((n) => n.nodeType === 3).map((n) => n.textContent ?? '').join('').trim();
      type S = string | { css: string; own?: string; nth?: number; in?: S; up?: number; pseudo?: '::before' | '::after' };
      const resolve = (sel: S, scope: Element | null): Element | null => {
        if (!scope) return null;
        const o = typeof sel === 'string' ? ({ css: sel } as Exclude<S, string>) : sel;
        const base = o.in ? resolve(o.in, scope) : scope;
        if (!base) return null;
        let list = [...base.querySelectorAll(o.css)];
        if (o.own !== undefined) list = list.filter((e) => own(e) === o.own);
        let el: Element | null = list[o.nth ?? 0] ?? null;
        for (let i = 0; el && i < (o.up ?? 0); i++) el = el.parentElement;
        return el;
      };

      const canvas = document.createElement('canvas').getContext('2d');
      const hex = (n: number) => Math.round(n).toString(16).padStart(2, '0');
      const color = (value: string): string => {
        const rgb = /^rgba?\(\s*([\d.]+)[,\s]+([\d.]+)[,\s]+([\d.]+)(?:[,\s/]+([\d.]+%?))?\s*\)$/.exec(value);
        let r: number, g: number, b: number, a: number;
        if (rgb) {
          [r, g, b] = [Number(rgb[1]), Number(rgb[2]), Number(rgb[3])];
          a = rgb[4] === undefined ? 1 : rgb[4].endsWith('%') ? parseFloat(rgb[4]) / 100 : Number(rgb[4]);
        } else if (canvas) {
          // color(srgb …), color-mix() já resolvido pelo navegador, etc.: lê pelo canvas.
          canvas.clearRect(0, 0, 1, 1);
          canvas.fillStyle = '#000';
          canvas.fillStyle = value;
          canvas.fillRect(0, 0, 1, 1);
          const d = canvas.getImageData(0, 0, 1, 1).data;
          [r, g, b, a] = [d[0], d[1], d[2], d[3] / 255];
        } else return value;
        if (a === 0) return 'transparent';
        return `#${hex(r)}${hex(g)}${hex(b)}${a < 1 ? ` /${a.toFixed(3).replace(/0+$/, '')}` : ''}`;
      };
      const shadow = (value: string): string =>
        value === 'none' ? 'none' : value.replace(/rgba?\([^)]*\)|color\([^)]*\)/g, (m) => color(m)).replace(/\s+/g, ' ').trim();
      const px = (v: string) => (v.endsWith('px') ? `${Number(parseFloat(v).toFixed(2))}` : v);
      const four = (s: CSSStyleDeclaration, a: string, b: string, c: string, d: string) => [a, b, c, d].map((k) => px(s.getPropertyValue(k))).join(' ');

      const out: Record<string, { found: boolean; values: Record<string, string> }> = {};
      for (const req of reqs) {
        const el = resolve(req.sel as S, root);
        if (!el) { out[req.id] = { found: false, values: {} }; continue; }
        // Um elemento pode servir a mais de um par (ex.: a mesma entrada do mockup): ids em data-geo-ids, separados por espaço.
        const tokens = (e: Element) => (e.getAttribute('data-geo-ids') ?? '').split(' ').filter(Boolean);
        document.querySelectorAll(`[data-geo-ids~="${req.id}"]`).forEach((e) => e.setAttribute('data-geo-ids', tokens(e).filter((t) => t !== req.id).join(' ')));
        el.setAttribute('data-geo-ids', [...tokens(el), req.id].join(' '));
        const pseudo = typeof req.sel === 'object' ? req.sel.pseudo : undefined;
        const s = getComputedStyle(el, pseudo ?? null);
        const rect = el.getBoundingClientRect();
        // Pseudo-elemento: sem retângulo próprio; a largura e a altura computadas valem.
        const r = pseudo ? { width: parseFloat(s.width), height: parseFloat(s.height) } : rect;
        const v: Record<string, string> = {};
        for (const g of req.groups) {
          switch (g) {
            case 'box': v.width = `${Number(r.width.toFixed(2))}`; v.height = `${Number(r.height.toFixed(2))}`; break;
            case 'width': v.width = `${Number(r.width.toFixed(2))}`; break;
            case 'height': v.height = `${Number(r.height.toFixed(2))}`; break;
            case 'grid': v['grid-template-columns'] = s.gridTemplateColumns === 'none' ? 'none' : s.gridTemplateColumns.split(' ').map((t) => px(t)).join(' '); break;
            case 'padding': v.padding = four(s, 'padding-top', 'padding-right', 'padding-bottom', 'padding-left'); break;
            case 'margin': v.margin = four(s, 'margin-top', 'margin-right', 'margin-bottom', 'margin-left'); break;
            case 'gap': v.gap = `${px(s.rowGap === 'normal' ? '0px' : s.rowGap)} ${px(s.columnGap === 'normal' ? '0px' : s.columnGap)}`; break;
            case 'border': {
              v['border-width'] = four(s, 'border-top-width', 'border-right-width', 'border-bottom-width', 'border-left-width');
              // estilo e cor só valem onde há largura; lados sem borda não entram.
              const sides = ['top', 'right', 'bottom', 'left'].filter((k) => parseFloat(s.getPropertyValue(`border-${k}-width`)) > 0);
              v['border-style'] = sides.length ? [...new Set(sides.map((k) => s.getPropertyValue(`border-${k}-style`)))].join('+') : 'none';
              v['border-color'] = sides.length ? [...new Set(sides.map((k) => color(s.getPropertyValue(`border-${k}-color`))))].join('+') : 'none';
              v['border-radius'] = four(s, 'border-top-left-radius', 'border-top-right-radius', 'border-bottom-right-radius', 'border-bottom-left-radius');
              break;
            }
            case 'font':
              v['font-family'] = s.fontFamily; v['font-size'] = s.fontSize; v['font-weight'] = s.fontWeight;
              v['line-height'] = px(s.lineHeight); v['letter-spacing'] = px(s.letterSpacing);
              break;
            case 'text': v['text-transform'] = s.textTransform; v['text-align'] = s.textAlign === 'start' ? 'left' : s.textAlign; v['font-variant-numeric'] = s.fontVariantNumeric; break;
            case 'color': v.color = color(s.color); break;
            case 'bg': v['background-color'] = color(s.backgroundColor); break;
            case 'shadow': v['box-shadow'] = shadow(s.boxShadow); break;
            case 'opacity': v.opacity = s.opacity; break;
            case 'outline': {
              const visible = s.outlineStyle !== 'none' && parseFloat(s.outlineWidth) > 0;
              v['outline-width'] = visible ? px(s.outlineWidth) : '0'; v['outline-style'] = visible ? s.outlineStyle : 'none';
              v['outline-color'] = visible ? color(s.outlineColor) : 'none'; v['outline-offset'] = visible ? px(s.outlineOffset) : '0';
              break;
            }
            case 'layout': v.display = s.display; v['flex-direction'] = s.display.includes('flex') ? s.flexDirection : '-'; v['align-items'] = s.alignItems; v['justify-content'] = s.justifyContent; break;
          }
        }
        out[req.id] = { found: true, values: v };
      }
      return out;
    },
    { rootLabel, requests },
  );
}

/** Mede de novo o elemento já marcado (data-geo-ids), por exemplo depois de hover ou foco. */
export async function measureMarked(page: Page, id: string, groups: Group[]): Promise<Measured> {
  const res = await measureAll(page, '', [{ id, sel: { css: `[data-geo-ids~="${id}"]` }, groups }]);
  return res[id] ?? { found: false, values: {} };
}

// ---------------------------------------------------------------- comparação (Node)

export const PX_TOLERANCE = 0.5;
export const NUM_TOLERANCE = 0.01;

export interface PropResult {
  prop: string;
  mockup: string;
  web: string;
  /** descrição da diferença ('' quando igual): maior |Δ| em px ou 'texto' */
  diff: string;
  equal: boolean;
}

const familyPrimary = (family: string): string => (family.split(',')[0] ?? '').trim().replace(/["']/g, '');

/** Compara dois valores de uma propriedade conforme o tipo (px/num com tolerância; exact por igualdade). */
export function compareValue(prop: string, mockup: string, web: string): PropResult {
  const kind = kindOf(prop);
  if (mockup === web) return { prop, mockup, web, diff: '', equal: true };
  if (prop === 'font-family' && familyPrimary(mockup) === familyPrimary(web)) {
    // Mesma família principal; só a pilha de reserva difere (visível apenas se a fonte local falhar).
    return { prop, mockup, web, diff: 'reserva', equal: false };
  }
  if (kind !== 'exact') {
    const a = mockup.split(' ');
    const b = web.split(' ');
    if (a.length === b.length) {
      const tolerance = kind === 'px' ? PX_TOLERANCE : NUM_TOLERANCE;
      const nums = a.map((t, i) => [Number(t), Number(b[i])]);
      if (nums.every(([x, y]) => Number.isFinite(x) && Number.isFinite(y))) {
        const delta = Math.max(...nums.map(([x, y]) => Math.abs(x - y)));
        const equal = delta <= tolerance + 1e-9;
        return { prop, mockup, web, diff: equal ? '' : `Δ${Number(delta.toFixed(2))}${kind === 'px' ? 'px' : ''}`, equal };
      }
    }
  }
  return { prop, mockup, web, diff: 'texto', equal: false };
}

/** Compara dois conjuntos de valores medidos (só as propriedades presentes nos dois). */
export function compareValues(mockup: Values, web: Values): PropResult[] {
  return Object.keys(mockup).map((prop) => compareValue(prop, mockup[prop], web[prop] ?? '(ausente)'));
}

/** Forma curta para exibir (4 lados iguais viram um; pares viram dois), sem alterar o valor comparado. */
export function show(value: string): string {
  const t = value.split(' ');
  if (t.length === 4 && t.every((x) => /^-?[\d.]+$/.test(x))) {
    const [a, b, c, d] = t;
    const px = (x: string) => `${x}px`;
    if (a === b && b === c && c === d) return px(a);
    if (a === c && b === d) return `${px(a)} ${px(b)}`;
    return t.map(px).join(' ');
  }
  if (t.length === 2 && t.every((x) => /^-?[\d.]+$/.test(x))) return t[0] === t[1] ? `${t[0]}px` : t.map((x) => `${x}px`).join(' ');
  if (/^-?[\d.]+$/.test(value)) return value;
  return value;
}
