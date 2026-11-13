// Verificações de acessibilidade sem axe-core (não instalado; ver docs/arquitetura/ond07/07-T13-guardas-a11y.md, P-01). Ferramenta de teste.
// Cada função roda no navegador (page.evaluate) e devolve a lista de violações em texto; lista vazia = passou.
import type { Page } from '@playwright/test';

/** Rótulos, nomes acessíveis, landmarks, ids e referências ARIA da página aberta. */
export async function labelViolations(page: Page): Promise<string[]> {
  return page.evaluate(() => {
    const out: string[] = [];
    const visible = (el: Element) => (el as HTMLElement).checkVisibility({ visibilityProperty: true, opacityProperty: false }) && !el.closest('[aria-hidden="true"]');
    const describe = (el: Element) => `<${el.tagName.toLowerCase()}${el.id ? `#${el.id}` : ''}${el.className && typeof el.className === 'string' ? `.${el.className.trim().split(/\s+/)[0]}` : ''}>`;
    const text = (el: Element): string => {
      let value = '';
      el.childNodes.forEach((node) => {
        if (node.nodeType === Node.TEXT_NODE) value += node.textContent ?? '';
        else if (node instanceof Element && node.getAttribute('aria-hidden') !== 'true') value += node.tagName === 'IMG' ? (node.getAttribute('alt') ?? '') : text(node);
      });
      return value.trim();
    };
    const nameOf = (el: Element): string => {
      const labelledby = el.getAttribute('aria-labelledby');
      if (labelledby) return labelledby.split(/\s+/).map((id) => document.getElementById(id)?.textContent ?? '').join(' ').trim();
      const label = el.getAttribute('aria-label')?.trim();
      if (label) return label;
      if (el instanceof HTMLInputElement || el instanceof HTMLSelectElement || el instanceof HTMLTextAreaElement) {
        const fromLabels = Array.from(el.labels ?? []).map((l) => l.textContent ?? '').join(' ').trim();
        if (fromLabels) return fromLabels;
        if (el instanceof HTMLInputElement && ['button', 'submit', 'reset'].includes(el.type) && el.value) return el.value;
      } else {
        const content = text(el);
        if (content) return content;
      }
      return el.getAttribute('title')?.trim() ?? '';
    };

    if (!document.documentElement.lang) out.push('html sem lang');
    if (!document.title.trim()) out.push('página sem <title>');
    const h1 = Array.from(document.querySelectorAll('h1')).filter(visible);
    if (h1.length !== 1) out.push(`${h1.length} <h1> visíveis (esperado 1)`);
    const mains = document.querySelectorAll('main');
    if (mains.length !== 1) out.push(`${mains.length} <main> (esperado 1)`);
    const navs = Array.from(document.querySelectorAll('nav'));
    for (const nav of navs) if (navs.length > 1 && !nav.getAttribute('aria-label') && !nav.getAttribute('aria-labelledby')) out.push(`${describe(nav)} sem nome entre várias <nav>`);
    const skip = document.querySelector('a.skip-link');
    if (skip && !document.querySelector(skip.getAttribute('href') ?? '#__ausente__')) out.push('o link "ir para o conteúdo" aponta para um alvo que não existe');

    for (const el of Array.from(document.querySelectorAll('input, select, textarea'))) {
      if (el instanceof HTMLInputElement && el.type === 'hidden') continue;
      if (!visible(el) && !(el as HTMLInputElement).classList.contains('switch-input')) continue;
      if (!nameOf(el)) out.push(`${describe(el)} (${(el as HTMLInputElement).type ?? el.tagName}) sem rótulo`);
    }
    for (const el of Array.from(document.querySelectorAll('button, a[href], [role="button"], [role="link"], [role="tab"], [role="menuitem"], summary'))) {
      if (!visible(el)) continue;
      if (!nameOf(el)) out.push(`${describe(el)} sem nome acessível`);
    }
    for (const img of Array.from(document.querySelectorAll('img'))) if (!img.hasAttribute('alt') && img.getAttribute('role') !== 'presentation') out.push(`${describe(img)} sem alt`);
    for (const dialog of Array.from(document.querySelectorAll('dialog'))) if (!dialog.getAttribute('aria-labelledby') && !dialog.getAttribute('aria-label')) out.push(`${describe(dialog)} sem nome`);
    for (const svg of Array.from(document.querySelectorAll('svg[role="img"]'))) if (!nameOf(svg)) out.push(`${describe(svg)} role=img sem nome`);

    const ids = new Map<string, number>();
    for (const el of Array.from(document.querySelectorAll('[id]'))) ids.set(el.id, (ids.get(el.id) ?? 0) + 1);
    for (const [id, count] of ids) if (count > 1) out.push(`id duplicado: ${id}`);
    for (const attribute of ['aria-labelledby', 'aria-describedby', 'aria-controls']) {
      for (const el of Array.from(document.querySelectorAll(`[${attribute}]`))) {
        for (const id of (el.getAttribute(attribute) ?? '').split(/\s+/).filter(Boolean)) {
          // Tolerado: aria-controls de região recolhida (controle com expandido=false) e aria-describedby para "<campo>-error", que só existe
          // enquanto há erro (o campo traz a referência fixa e o <FieldError> só é montado com a mensagem; o leitor de tela ignora o id ausente).
          const collapsed = attribute === 'aria-controls' && el.getAttribute('aria-expanded') === 'false';
          const errorSlot = attribute === 'aria-describedby' && /-error$/.test(id);
          if (!document.getElementById(id) && !collapsed && !errorSlot) out.push(`${describe(el)} ${attribute} aponta para #${id}, que não existe`);
        }
      }
    }
    const ROLES = new Set(['alert', 'alertdialog', 'application', 'article', 'banner', 'button', 'cell', 'checkbox', 'columnheader', 'combobox', 'complementary', 'contentinfo', 'dialog', 'document', 'feed', 'figure', 'form', 'grid', 'gridcell', 'group', 'heading', 'img', 'link', 'list', 'listbox', 'listitem', 'log', 'main', 'menu', 'menubar', 'menuitem', 'menuitemcheckbox', 'menuitemradio', 'navigation', 'none', 'note', 'option', 'presentation', 'progressbar', 'radio', 'radiogroup', 'region', 'row', 'rowgroup', 'rowheader', 'scrollbar', 'search', 'searchbox', 'separator', 'slider', 'spinbutton', 'status', 'switch', 'tab', 'table', 'tablist', 'tabpanel', 'term', 'textbox', 'timer', 'toolbar', 'tooltip', 'tree', 'treegrid', 'treeitem']);
    for (const el of Array.from(document.querySelectorAll('[role]'))) for (const role of (el.getAttribute('role') ?? '').split(/\s+/)) if (role && !ROLES.has(role)) out.push(`${describe(el)} role inválido: ${role}`);
    for (const el of Array.from(document.querySelectorAll('[tabindex]'))) if (Number(el.getAttribute('tabindex')) > 0) out.push(`${describe(el)} tabindex positivo`);
    return out;
  });
}

/**
 * Estouro horizontal: elementos cuja borda direita passa da janela e que não estão dentro de um contêiner com rolagem própria.
 * Abre todo <details> antes de medir (o conteúdo recolhido não é visível, mas é a tela que a pessoa abre com o teclado).
 */
export async function overflowViolations(page: Page): Promise<string[]> {
  return page.evaluate(() => {
    const out: string[] = [];
    for (const details of Array.from(document.querySelectorAll('details:not([open])'))) (details as HTMLDetailsElement).open = true;
    const root = document.documentElement;
    if (root.scrollWidth > root.clientWidth + 1) out.push(`a página rola na horizontal (${root.scrollWidth} > ${root.clientWidth})`);
    const scrolls = (el: Element) => { const o = getComputedStyle(el).overflowX; return o === 'auto' || o === 'scroll' || o === 'hidden' || o === 'clip'; };
    for (const el of Array.from(document.body.querySelectorAll('*'))) {
      const box = el.getBoundingClientRect();
      if (box.width === 0 || box.height === 0 || box.right <= root.clientWidth + 1) continue;
      const style = getComputedStyle(el);
      if (style.position === 'fixed' || style.visibility === 'hidden' || style.display === 'none') continue;
      let host: Element | null = el.parentElement;
      let contained = false;
      while (host && host !== document.body) { if (scrolls(host)) { contained = true; break; } host = host.parentElement; }
      if (!contained && !el.closest('.sr-only, [aria-hidden="true"]')) out.push(`<${el.tagName.toLowerCase()}${el.className && typeof el.className === 'string' ? `.${el.className.trim().split(/\s+/)[0]}` : ''}> passa da janela (direita ${Math.round(box.right)} > ${root.clientWidth})`);
    }
    return out.slice(0, 12);
  });
}

export type Contrast = { text: string; ratio: number; need: number; fg: string; bg: string };

/** Razão de contraste (WCAG 2.x) de cada texto visível contra o fundo efetivo; fundo com imagem/gradiente é contado como indeterminado. */
export async function contrastViolations(page: Page): Promise<{ violations: Contrast[]; checked: number; undetermined: number }> {
  return page.evaluate(() => {
    type RGBA = [number, number, number, number];
    const parse = (value: string): RGBA => {
      const m = value.match(/rgba?\(([^)]+)\)/) ?? value.match(/color\(srgb ([^)]+)\)/);
      if (!m) return [0, 0, 0, 0];
      const parts = m[1].replace('/', ' ').split(/[\s,]+/).filter(Boolean).map(Number);
      const scale = value.startsWith('color(') ? 255 : 1;
      return [parts[0] * scale, parts[1] * scale, parts[2] * scale, parts.length > 3 ? parts[3] : 1];
    };
    const over = (top: RGBA, bottom: RGBA): RGBA => {
      const a = top[3] + bottom[3] * (1 - top[3]);
      return a === 0 ? [0, 0, 0, 0] : [0, 1, 2].map((i) => (top[i] * top[3] + bottom[i] * bottom[3] * (1 - top[3])) / a).concat(a) as RGBA;
    };
    const lum = ([r, g, b]: RGBA) => { const f = (c: number) => { const s = c / 255; return s <= 0.03928 ? s / 12.92 : ((s + 0.055) / 1.055) ** 2.4; }; return 0.2126 * f(r) + 0.7152 * f(g) + 0.0722 * f(b); };
    const hex = ([r, g, b]: RGBA) => `rgb(${Math.round(r)},${Math.round(g)},${Math.round(b)})`;

    const backdrop = (el: Element): RGBA | null => {
      const layers: RGBA[] = [];
      for (let node: Element | null = el; node; node = node.parentElement) {
        const style = getComputedStyle(node);
        if (style.backgroundImage !== 'none') return null;
        const color = parse(style.backgroundColor);
        if (color[3] > 0) { layers.push(color); if (color[3] === 1) break; }
      }
      let acc: RGBA = parse(getComputedStyle(document.documentElement).backgroundColor);
      if (acc[3] === 0) acc = [255, 255, 255, 1];
      for (const layer of layers.reverse()) acc = over(layer, acc);
      return acc;
    };
    const opacityOf = (el: Element) => { let o = 1; for (let n: Element | null = el; n; n = n.parentElement) o *= Number(getComputedStyle(n).opacity); return o; };

    const violations: Contrast[] = [];
    let checked = 0;
    let undetermined = 0;
    for (const el of Array.from(document.body.querySelectorAll('*'))) {
      const own = Array.from(el.childNodes).filter((n) => n.nodeType === Node.TEXT_NODE && (n.textContent ?? '').trim()).map((n) => n.textContent!.trim()).join(' ');
      if (!own || !(el as HTMLElement).checkVisibility({ visibilityProperty: true, contentVisibilityAuto: true })) continue;
      // Região em carregamento (aria-busy) fica a 65% de opacidade por desenho e é transitória: não é o estado final medido.
      if (el.closest('[aria-busy="true"], [disabled], [aria-disabled="true"], script, style, canvas, .sr-only, [aria-hidden="true"]')) continue;
      const style = getComputedStyle(el);
      const rect = el.getBoundingClientRect();
      if (rect.width < 2 || rect.height < 2 || style.clip !== 'auto' && style.position === 'absolute' && rect.width <= 1) continue;
      const bg = backdrop(el);
      if (!bg) { undetermined++; continue; }
      const fgRaw = parse(style.color);
      const fg = over([fgRaw[0], fgRaw[1], fgRaw[2], fgRaw[3] * opacityOf(el)], bg);
      const l1 = lum(fg), l2 = lum(bg);
      const ratio = (Math.max(l1, l2) + 0.05) / (Math.min(l1, l2) + 0.05);
      const size = parseFloat(style.fontSize);
      const bold = Number(style.fontWeight) >= 700;
      const need = size >= 24 || (size >= 18.66 && bold) ? 3 : 4.5;
      checked++;
      if (ratio < need) violations.push({ text: own.slice(0, 60), ratio: Math.round(ratio * 100) / 100, need, fg: hex(fg), bg: hex(bg) });
    }
    return { violations, checked, undetermined };
  });
}
