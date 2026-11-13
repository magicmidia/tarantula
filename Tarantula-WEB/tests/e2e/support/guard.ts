// Núcleo dos guardas E2E (07-T13): varredura de texto visível/atributos e percurso das páginas navegáveis. Ferramenta de teste.
import { readFileSync } from 'node:fs';
import path from 'node:path';
import { fileURLToPath } from 'node:url';
import type { Page } from '@playwright/test';

export const MOCKUP_LITERALS: string[] = JSON.parse(readFileSync(path.join(path.dirname(fileURLToPath(import.meta.url)), 'mockup-literals.json'), 'utf8'));

/** Marcadores de funcionalidade futura ou texto de enchimento. */
export const MARKERS: [string, RegExp][] = [
  ['em breve', /em breve/i], // sem \b: o innerText junta spans vizinhos ("AlertasEm breve")
  ['coming soon', /coming soon/i],
  ['TODO', /\bTODO\b/],
  ['lorem ipsum', /\blorem ipsum\b|\bdolor sit amet\b/i],
];

export type Hit = { kind: string; text: string; url: string };

/**
 * Exceções: dívida declarada do produto, não permissão. Cada uma casa uma frase exata (e a rota) e é conferida contra
 * obsolescência (sem ocorrência na varredura do administrador, o teste falha: corrigido, apague a exceção).
 */
export type Debt = { kind: string; text: RegExp; onlyPath?: RegExp; reason: string };
// Vazia desde a busca global (07-T15, DEC-134): a busca do topo é real e não tem mais exceção. O mecanismo fica para a próxima dívida.
export const KNOWN_DEBT: Debt[] = [];

/** Textos e atributos visíveis ao usuário ou a tecnologia assistiva, um por item. */
export async function collectTexts(page: Page): Promise<string[]> {
  return page.evaluate(() => {
    const out: string[] = [document.title];
    for (const line of document.body.innerText.split('\n')) if (line.trim()) out.push(line.trim());
    for (const el of Array.from(document.querySelectorAll('[aria-label],[title],[placeholder],[alt]'))) {
      for (const attribute of ['aria-label', 'title', 'placeholder', 'alt']) {
        const value = el.getAttribute(attribute);
        if (value && value.trim()) out.push(value.trim());
      }
    }
    for (const option of Array.from(document.querySelectorAll('option'))) if (option.textContent?.trim()) out.push(option.textContent.trim());
    return out;
  });
}

export function hitsIn(texts: string[], url: string): Hit[] {
  const hits: Hit[] = [];
  for (const text of texts) {
    for (const [kind, regex] of MARKERS) if (regex.test(text)) hits.push({ kind, text, url });
    for (const literal of MOCKUP_LITERALS) if (text.includes(literal)) hits.push({ kind: literal, text, url });
  }
  return hits;
}

/** Itens de navegação desabilitados ou sem destino: só vale o "Selecione uma organização" de Configurações (tem selo e dica). */
export async function inertNavigation(page: Page): Promise<string[]> {
  return page.evaluate(() => {
    const found: string[] = [];
    for (const el of Array.from(document.querySelectorAll('[aria-disabled="true"]'))) {
      const text = (el.textContent ?? '').trim();
      const justified = /Selecione$/.test(text) && Boolean(el.getAttribute('title'));
      if (!justified) found.push(`aria-disabled sem justificativa: "${text}"`);
    }
    for (const el of Array.from(document.querySelectorAll('nav a:not([href])'))) found.push(`link de navegação sem destino: "${(el.textContent ?? '').trim()}"`);
    return found;
  });
}

export function isDebt(hit: Hit, debts: Debt[] = KNOWN_DEBT): boolean {
  return debts.some((debt) => debt.kind === hit.kind && debt.text.test(hit.text) && (!debt.onlyPath || debt.onlyPath.test(new URL(hit.url).pathname)));
}

const SKIP_LINK = /\/(logout|export|download|recordings?)(\/|$|\?)|\/api\//;

/**
 * Percorre a WEB a partir de "/" seguindo os links internos de navegação, conteúdo e rodapé (largura em profundidade, no máximo `limit`
 * páginas). Chama `onPage` em cada página (e em cada aba aberta). Devolve os caminhos visitados.
 */
export async function crawl(page: Page, origin: string, onPage: (url: string) => Promise<void>, limit = 120): Promise<string[]> {
  const queue = ['/'];
  const seen = new Set<string>();
  while (queue.length > 0 && seen.size < limit) {
    const next = queue.shift() as string;
    if (seen.has(next)) continue;
    seen.add(next);
    await page.goto(next);
    await page.locator('main#conteudo').waitFor({ state: 'visible', timeout: 20_000 });
    await page.waitForLoadState('networkidle', { timeout: 4_000 }).catch(() => {});
    await onPage(page.url());
    // Abas de cada tela (Detalhe do ativo etc.): cada uma é escaneada.
    for (const tab of await page.getByRole('tab').all()) {
      if (!(await tab.isVisible()) || !(await tab.isEnabled())) continue;
      await tab.click();
      // A aba só passa a `aria-selected` quando a resposta chega (recarga parcial do Inertia): sem esta espera `networkidle` pode voltar antes de o pedido
      // sair e o guarda leria o DOM da aba anterior (07-T18: a aba Regras ganhou o painel e passou a ter mais botões que as vizinhas).
      await tab.evaluate((el) => new Promise<void>((resolve) => { const done = () => el.getAttribute('aria-selected') !== 'false'; if (done()) { resolve(); return; } const timer = setInterval(() => { if (done()) { clearInterval(timer); resolve(); } }, 50); setTimeout(() => { clearInterval(timer); resolve(); }, 3_000); })).catch(() => {});
      await page.waitForLoadState('networkidle', { timeout: 3_000 }).catch(() => {});
      await page.waitForFunction(() => !document.querySelector('[aria-busy="true"]'), null, { timeout: 3_000 }).catch(() => {});
      await onPage(page.url());
    }
    const hrefs = await page.evaluate(() => Array.from(document.querySelectorAll('nav a[href], main a[href], footer a[href]')).map((a) => (a as HTMLAnchorElement).href));
    for (const href of hrefs) {
      const url = new URL(href);
      if (url.origin !== origin || SKIP_LINK.test(url.pathname + url.search)) continue;
      const target = url.pathname;
      if (!seen.has(target)) queue.push(target);
    }
  }
  return [...seen];
}
