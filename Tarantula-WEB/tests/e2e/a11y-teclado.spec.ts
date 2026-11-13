// Acessibilidade final (07-T13): teclado. Foco visível em todo ponto de parada, ordem lógica (segue a ordem do documento), sem armadilha,
// link "ir para o conteúdo", e diálogos/painéis: foco entra, fica preso, Esc fecha e o foco volta a quem abriu.
import { expect, test, type Locator, type Page } from '@playwright/test';
import { BASE_URL, STATE_ADMIN } from './playwright.config';
import { crawl } from './support/guard';
import { labelViolations } from './support/a11y';

type Stop = { id: string; ring: boolean; backwards: boolean; inDialog: boolean; segmented: boolean; same: boolean };

/** Descreve o elemento em foco e diz se há indicador visível de foco (contorno, ou sombra de foco própria do campo ou do seu contêiner). */
async function focusState(page: Page): Promise<Stop | null> {
  return page.evaluate(() => {
    const el = document.activeElement as HTMLElement | null;
    if (!el || el === document.body || el === document.documentElement) return null;
    // Campos de data e hora têm várias paradas de Tab no mesmo elemento (dia, mês, ano) e o indicador é o realce do segmento (UA), que o estilo do elemento não mostra.
    const segmented = el instanceof HTMLInputElement && ['date', 'datetime-local', 'time', 'month', 'week'].includes(el.type);
    const outlined = (node: Element) => { const s = getComputedStyle(node); return s.outlineStyle !== 'none' && parseFloat(s.outlineWidth) > 0 && !/rgba\(.*, 0\)$/.test(s.outlineColor); };
    const shadowed = (node: Element | null) => !!node && getComputedStyle(node).boxShadow !== 'none';
    const sibling = el.classList.contains('switch-input') ? el.nextElementSibling : null; // interruptor: o indicador fica no trilho
    const ring = segmented || outlined(el) || (!sibling && shadowed(el)) || shadowed(el.closest('.input-with-action, .sidebar-search, .search')) || (!!sibling && outlined(sibling));
    const w = window as unknown as { __prevStop?: Element };
    const previous = w.__prevStop;
    const backwards = !!previous && previous !== el && !(previous.compareDocumentPosition(el) & Node.DOCUMENT_POSITION_FOLLOWING);
    const same = previous === el; // mesmo elemento da parada anterior (o texto do id pode coincidir entre elementos diferentes)
    w.__prevStop = el;
    const label = (el.getAttribute('aria-label') || el.textContent || (el as HTMLInputElement).name || '').trim().replace(/\s+/g, ' ').slice(0, 30);
    return { id: `${el.tagName.toLowerCase()}${el.id ? `#${el.id}` : ''}[${label}]`, ring, backwards, inDialog: !!el.closest('dialog'), segmented, same };
  });
}

/** Percorre com Tab até o foco sair da página (body) ou voltar ao primeiro item; devolve os pontos de parada. */
async function tabThrough(page: Page, max = 160): Promise<{ stops: Stop[]; ended: boolean }> {
  // Ponto de partida da navegação sequencial no início do documento (blur() sozinho o deixa no último elemento clicado ou com autofoco).
  await page.evaluate(() => {
    const { body } = document;
    body.setAttribute('tabindex', '-1'); body.focus(); body.removeAttribute('tabindex');
    delete (window as unknown as { __prevStop?: Element }).__prevStop;
  });
  const stops: Stop[] = [];
  for (let i = 0; i < max; i++) {
    await page.keyboard.press('Tab');
    const stop = await focusState(page);
    if (!stop) return { stops, ended: true };
    if (stops.length > 1 && stop.id === stops[0].id && !stop.segmented) return { stops, ended: true };
    stops.push(stop);
  }
  return { stops, ended: false };
}

function problems(stops: Stop[]): string[] {
  const out: string[] = [];
  stops.forEach((stop, i) => {
    if (!stop.ring) out.push(`sem indicador de foco: ${stop.id}`);
    if (stop.backwards && !stop.inDialog) out.push(`ordem de foco volta no documento: ${stops[i - 1]?.id} -> ${stop.id}`);
    if (stop.same && !stop.segmented) out.push(`armadilha de teclado: o Tab não saiu de ${stop.id}`);
  });
  return out;
}

/** O foco está num elemento da página fora do diálogo? (no corpo = foi à interface do navegador, como o <dialog> modal prevê: não conta). */
async function focusEscaped(dialog: Locator): Promise<boolean> {
  return dialog.evaluate((d) => { const a = document.activeElement; return !!a && a !== document.body && !d.contains(a); });
}

test.describe('controle (o verificador acusa o plantado e aceita o correto)', () => {
  test('o diálogo modal prende o foco e o não modal deixa escapar', async ({ page }) => {
    await page.setContent('<!doctype html><html lang="pt-BR"><body><button id="fora">fora</button><dialog id="d"><button id="dentro">dentro</button></dialog></body></html>');
    const dialog = page.locator('#d');

    await page.evaluate(() => (document.getElementById('d') as HTMLDialogElement).showModal());
    for (let i = 0; i < 4; i++) { await page.keyboard.press('Tab'); expect(await focusEscaped(dialog), `modal, Tab ${i + 1}`).toBe(false); }

    await page.evaluate(() => { const d = document.getElementById('d') as HTMLDialogElement; d.close(); d.show(); document.getElementById('fora')!.focus(); });
    expect(await focusEscaped(dialog), 'não modal: o foco em elemento de fora é acusado').toBe(true);
  });

  test('campo de data com várias paradas no mesmo elemento não é armadilha', async ({ page }) => {
    await page.setContent('<!doctype html><html lang="pt-BR"><body><button>A</button><input type="date" aria-label="De"><button>B</button></body></html>');
    const { stops, ended } = await tabThrough(page);

    expect(ended).toBe(true);
    expect(problems(stops)).toEqual([]);
  });

  test('acusa foco sem indicador, ordem invertida por tabindex e armadilha de teclado', async ({ page }) => {
    await page.setContent(`<!doctype html><html lang="pt-BR"><body><style>*:focus{outline:none}</style>
      <button id="a">A</button><button id="b">B</button>
      <input id="trap" onkeydown="if(event.key==='Tab'){event.preventDefault()}"></body></html>`);
    await page.locator('#a').focus();
    await page.keyboard.press('Tab'); // B
    const sem = await focusState(page);
    expect(sem?.ring, 'sem outline nem sombra: deve acusar').toBe(false);

    await page.locator('#trap').focus();
    const first = await focusState(page);
    await page.keyboard.press('Tab');
    const second = await focusState(page);
    expect(problems([first!, second!]).join('|')).toContain('armadilha de teclado');
    await page.locator('#a').focus();
    await focusState(page);
    await page.locator('#a').focus(); // mesmo elemento: previous === el não é "voltar"
    expect(problems([{ id: 'x', ring: true, backwards: true, inDialog: false, segmented: false, same: false }, { id: 'y', ring: true, backwards: true, inDialog: false, segmented: false, same: false }]).join('|')).toContain('ordem de foco volta');
  });

  test('aceita foco com contorno e ordem natural', async ({ page }) => {
    await page.setContent('<!doctype html><html lang="pt-BR"><body><style>button:focus-visible{outline:2px solid #00f}</style><button>A</button><button>B</button></body></html>');
    const { stops, ended } = await tabThrough(page);

    expect(ended).toBe(true);
    expect(stops.length).toBe(2);
    expect(problems(stops)).toEqual([]);
  });
});

test.describe('teclado na tela de entrada', () => {
  test('o foco percorre os campos com indicador visível, sem armadilha, e Enter envia', async ({ page }) => {
    await page.goto('/login');
    await page.locator('#username').waitFor();
    const { stops, ended } = await tabThrough(page);

    expect(ended).toBe(true);
    expect(stops.map((stop) => stop.id).join(' ')).toContain('#username');
    expect(stops.length).toBeGreaterThanOrEqual(5);
    expect(problems(stops)).toEqual([]);
  });
});

test.describe('teclado nas páginas autenticadas', () => {
  test.use({ storageState: STATE_ADMIN });

  test('toda página navegável: link de salto primeiro, foco visível, ordem do documento e sem armadilha', async ({ page }) => {
    const found = new Set<string>();
    let pages = 0;
    await crawl(page, new URL(BASE_URL).origin, async (url) => {
      const path = new URL(url).pathname;
      const { stops, ended } = await tabThrough(page);
      pages++;
      if (!ended) found.add(`${path}: o Tab não terminou em 160 paradas (possível armadilha)`);
      if (!stops[0]?.id.includes('Ir para o conteúdo')) found.add(`${path}: o primeiro Tab não vai ao link "Ir para o conteúdo" (foi ${stops[0]?.id})`);
      for (const item of problems(stops)) found.add(`${path}: ${item}`);
    });

    expect(pages).toBeGreaterThanOrEqual(8);
    expect([...found]).toEqual([]);
  });

  test('o link "Ir para o conteúdo" move o foco para o conteúdo principal', async ({ page }) => {
    await page.goto('/');
    await page.locator('main#conteudo').waitFor();
    await page.keyboard.press('Tab');
    await page.keyboard.press('Enter');

    expect(await page.evaluate(() => document.activeElement?.id)).toBe('conteudo');
  });
});

test.describe('painéis e diálogos', () => {
  test.use({ storageState: STATE_ADMIN });

  async function popoverRoundTrip(page: Page, trigger: ReturnType<Page['locator']>): Promise<void> {
    await trigger.focus();
    await page.keyboard.press('Enter');
    await expect(trigger, 'o botão deve informar que abriu').toHaveAttribute('aria-expanded', 'true');
    await page.keyboard.press('Escape');
    await expect(trigger, 'Esc deve fechar').toHaveAttribute('aria-expanded', 'false');
    expect(await trigger.evaluate((el) => el === document.activeElement), 'o foco deve voltar ao botão que abriu').toBe(true);
  }

  test('sino de notificações: Enter abre, Esc fecha e o foco volta ao botão', async ({ page }) => {
    await page.goto('/');
    await page.locator('main#conteudo').waitFor();

    await popoverRoundTrip(page, page.locator('button.bell-button'));
  });

  test('painel da conta (barra móvel): Enter abre, Esc fecha e o foco volta ao botão', async ({ page }) => {
    await page.setViewportSize({ width: 390, height: 844 }); // o avatar só existe na barra móvel (< 768 px)
    await page.goto('/');
    await page.locator('main#conteudo').waitFor();

    await popoverRoundTrip(page, page.locator('button.header-avatar'));
  });

  test('cada diálogo aberto por botão: foco entra e fica preso, rótulos corretos, Esc fecha e o foco volta', async ({ page }) => {
    const OPENER = /^(novo|nova|adicionar|criar|importar|agendar|registrar|cadastrar|vincular|reportar|editar|configurar)/i;
    const verified: string[] = [];
    const found = new Set<string>();

    await crawl(page, new URL(BASE_URL).origin, async (url) => {
      const path = new URL(url).pathname;
      const labels = await page.locator('main button:not([disabled]), footer button:not([disabled])').evaluateAll((buttons) => buttons.map((b, i) => ({ i, text: (b.getAttribute('aria-label') || b.textContent || '').trim() })));
      for (const { i, text } of labels) {
        if (!OPENER.test(text)) continue;
        const opener = page.locator('main button:not([disabled]), footer button:not([disabled])').nth(i);
        if (!(await opener.isVisible())) continue;
        await opener.click();
        const dialog = page.locator('dialog[open]');
        if ((await dialog.count()) === 0) { await page.keyboard.press('Escape'); continue; }
        const title = (await dialog.locator('.dlg-title').first().textContent())?.trim() ?? text;
        verified.push(`${path} → ${title}`);

        if (!(await dialog.evaluate((d) => d.contains(document.activeElement)))) found.add(`${path} [${title}]: o foco não entrou no diálogo`);
        for (const item of await labelViolations(page)) found.add(`${path} [${title}]: ${item}`);
        const focusable = await dialog.evaluate((d) => d.querySelectorAll('button:not([disabled]), a[href], input:not([disabled]):not([type=hidden]), select:not([disabled]), textarea:not([disabled]), [tabindex]:not([tabindex="-1"])').length);
        for (let n = 0; n < focusable + 2; n++) {
          await page.keyboard.press('Tab');
          // Dentro do diálogo, ou no corpo (o foco foi à interface do navegador, como o <dialog> modal prevê); nunca em elemento da página por trás.
          if (await focusEscaped(dialog)) { found.add(`${path} [${title}]: o Tab chegou a um elemento fora do diálogo modal`); break; }
        }
        await page.keyboard.press('Escape');
        if ((await page.locator('dialog[open]').count()) > 0) { found.add(`${path} [${title}]: Esc não fechou o diálogo`); await page.locator('dialog[open] .dlg-close').first().click().catch(() => {}); continue; }
        if (!(await opener.evaluate((el) => el === document.activeElement))) found.add(`${path} [${title}]: o foco não voltou ao botão que abriu`);
      }
    });

    console.log(`[diálogos] ${verified.length} verificados: ${verified.join(' | ')}`);
    expect(verified.length, 'diálogos verificados (o teste não pode passar vazio)').toBeGreaterThanOrEqual(3);
    expect([...found]).toEqual([]);
  });
});
