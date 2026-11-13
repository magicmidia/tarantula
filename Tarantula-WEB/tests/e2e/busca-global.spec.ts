// Busca global do topo (07-T15, DEC-134): o campo é real (rótulo, sem "em breve"), os resultados vêm agrupados por tipo, o teclado funciona de ponta a
// ponta (setas, Enter, Esc, foco que volta a quem o tinha) e cada estado (carregando, vazio, erro) aparece com texto. Roda contra o SERVER falso
// (`fake-server.mjs`), que responde por texto e SEM regra de permissão: o recorte por papel e por organização é provado nos testes do SERVER real.
import AxeBuilder from '@axe-core/playwright';
import { expect, test, type Page } from '@playwright/test';
import { STATE_ADMIN, STATE_LEITOR } from './playwright.config';

const LABEL = 'Buscar dispositivos, organizações e usuários';
const field = (page: Page) => page.getByRole('combobox', { name: LABEL });
// Só as opções da busca: o seletor de organização da conta também tem <option>.
const results = (page: Page) => page.getByRole('listbox', { name: 'Resultados da busca' }).getByRole('option');

async function ready(page: Page) {
  await page.goto('/');
  await expect(field(page)).toBeEnabled();
  return field(page);
}

test.describe('busca global do topo como administrador global', () => {
  test.use({ storageState: STATE_ADMIN });

  test('o campo é real: rótulo próprio, habilitado e sem "em breve"', async ({ page }) => {
    const box = await ready(page);
    await expect(box).toHaveAttribute('aria-autocomplete', 'list');
    await expect(box).toHaveAttribute('aria-expanded', 'false');
    await expect(page.locator('.sidebar')).not.toContainText(/em breve/i);
    expect(await page.locator('.sidebar-search input').getAttribute('aria-label')).not.toMatch(/em breve/i);
  });

  test('digitar mostra os resultados agrupados por tipo, na ordem do SERVER dentro de cada grupo', async ({ page }) => {
    const box = await ready(page);
    await box.fill('ensaio');
    await expect(page.getByText('Buscando…').first()).toBeVisible(); // estado carregando, antes da resposta
    const list = page.getByRole('listbox', { name: 'Resultados da busca' });
    await expect(list).toBeVisible();
    await expect(box).toHaveAttribute('aria-expanded', 'true');
    const groups = list.getByRole('group');
    await expect(groups).toHaveCount(3);
    await expect(groups.nth(0)).toContainText('Dispositivos');
    await expect(groups.nth(1)).toContainText('Organizações');
    await expect(groups.nth(2)).toContainText('Usuários');
    await expect(groups.nth(0).getByRole('option')).toHaveText([/ensaio-sw-01\.invalid/, /ensaio-sw-02\.invalid/]);
    await expect(list.getByRole('option')).toHaveCount(4);
  });

  test('aria-controls só aponta para a lista quando ela existe (nunca para um id ausente)', async ({ page }) => {
    const box = await ready(page);
    const target = async () => {
      const id = await box.getAttribute('aria-controls');
      return { id, exists: id === null ? null : (await page.locator(`[id="${id}"]`).count()) > 0 };
    };
    expect(await target()).toEqual({ id: null, exists: null }); // ocioso: sem painel
    await box.fill('ensaio');
    await expect(results(page)).toHaveCount(4);
    expect(await target()).toEqual({ id: 'busca-global-lista', exists: true }); // aberto: o listbox existe
    await expect(page.getByRole('listbox', { name: 'Resultados da busca' })).toHaveAttribute('id', 'busca-global-lista');
    await box.press('Escape'); // painel fechado, texto guardado
    await expect(page.getByRole('listbox')).toHaveCount(0);
    expect(await target()).toEqual({ id: null, exists: null });
    await box.fill('zzzz'); // vazio: há painel, mas não há lista
    await expect(page.getByText(/Nada encontrado para “zzzz”/)).toBeVisible();
    expect(await target()).toEqual({ id: null, exists: null });
  });

  test('varredura que estourou o tempo no SERVER (503 com Retry-After) aparece como ocupado, não como falha', async ({ page }) => {
    const box = await ready(page);
    await box.fill('ocupada');
    await expect(page.locator('.search-panel')).toContainText('A busca está ocupada ou demorou demais');
    await expect(page.locator('.search-panel').getByRole('alert')).toHaveCount(0); // não é o erro de falha
    await expect(page.getByText(/Nada encontrado/)).toHaveCount(0);
  });

  test('o teclado percorre as opções, Enter abre, Esc fecha o painel e depois limpa o campo', async ({ page }) => {
    const box = await ready(page);
    await box.fill('ensaio');
    const options = results(page);
    await expect(options).toHaveCount(4);
    // Setas: o foco fica no campo e a opção ativa é apontada por aria-activedescendant (com a volta nas pontas).
    await box.press('ArrowDown');
    await expect(options.nth(0)).toHaveAttribute('aria-selected', 'true');
    expect(await box.getAttribute('aria-activedescendant')).toBe(await options.nth(0).getAttribute('id'));
    await box.press('ArrowUp');
    await expect(options.nth(3)).toHaveAttribute('aria-selected', 'true');
    await box.press('ArrowDown');
    await expect(options.nth(0)).toHaveAttribute('aria-selected', 'true');
    await expect(options.nth(3)).toHaveAttribute('aria-selected', 'false');
    await expect(box).toBeFocused();
    // Esc 1: fecha o painel e guarda o texto; Esc 2: limpa.
    await box.press('Escape');
    await expect(page.getByRole('listbox')).toHaveCount(0);
    await expect(box).toHaveValue('ensaio');
    await expect(box).toHaveAttribute('aria-expanded', 'false');
    await box.press('Escape');
    await expect(box).toHaveValue('');
    // Enter na opção ativa abre o dispositivo (organização e id do resultado, nunca outro).
    await box.fill('ensaio');
    await expect(options).toHaveCount(4);
    await box.press('ArrowDown');
    await box.press('Enter');
    await expect(page).toHaveURL(/\/organizations\/org-e2e\/assets\/asset-e2e$/);
  });

  test('axe: campo e painel de resultados abertos, com opção ativa, sem violação de WCAG A/AA (claro e escuro)', async ({ page }) => {
    for (const scheme of ['light', 'dark'] as const) {
      await page.emulateMedia({ colorScheme: scheme });
      const box = await ready(page);
      await box.fill('ensaio');
      await expect(results(page)).toHaveCount(4);
      await box.press('ArrowDown');
      const found = await new AxeBuilder({ page }).include('.search-box').withTags(['wcag2a', 'wcag2aa', 'wcag21a', 'wcag21aa']).analyze();
      expect(found.violations.map((v) => `${v.id}: ${v.nodes.map((n) => n.target.join(' ')).join(', ')}`), `axe (${scheme})`).toEqual([]);
    }
  });

  test('Enter sem opção ativa não abre nada', async ({ page }) => {
    const box = await ready(page);
    await box.fill('ensaio');
    await expect(results(page)).toHaveCount(4);
    await box.press('Enter');
    await expect(page).toHaveURL(/\/$/);
  });

  test('Ctrl+K leva ao campo e o segundo Esc devolve o foco a quem o tinha', async ({ page }) => {
    await ready(page);
    const link = page.getByRole('link', { name: 'Visão geral' }).first();
    await link.focus();
    await page.keyboard.press('Control+k');
    await expect(field(page)).toBeFocused();
    await page.keyboard.press('Escape');
    await expect(link).toBeFocused();
  });

  test('sair do campo com Tab fecha o painel; o foco não fica preso', async ({ page }) => {
    const box = await ready(page);
    await box.fill('ensaio');
    await expect(page.getByRole('listbox')).toBeVisible();
    await page.keyboard.press('Tab');
    await expect(box).not.toBeFocused();
    await expect(page.getByRole('listbox')).toHaveCount(0);
  });

  test('sem resultado diz que nada foi achado; falha do SERVER é erro, nunca "nada encontrado"', async ({ page }) => {
    const box = await ready(page);
    await box.fill('zzzz');
    await expect(page.getByText(/Nada encontrado para “zzzz”/)).toBeVisible();
    await box.fill('falha');
    await expect(page.locator('.search-panel').getByRole('alert')).toContainText('Não foi possível buscar agora');
    await expect(page.getByText(/Nada encontrado/)).toHaveCount(0);
    // Um caractere só não busca: nada é pedido e o painel não abre.
    await box.fill('e');
    await expect(page.locator('.search-panel')).toHaveCount(0);
  });
});

test.describe('busca global do topo como leitor', () => {
  test.use({ storageState: STATE_LEITOR });

  test('o resultado é o que o SERVER devolveu: sem o grupo Usuários, que o SERVER não manda a quem não administra', async ({ page }) => {
    const box = await ready(page);
    await box.fill('ensaio');
    const list = page.getByRole('listbox', { name: 'Resultados da busca' });
    await expect(list).toBeVisible();
    await expect(list.getByRole('group')).toHaveCount(2);
    await expect(list).not.toContainText('Usuários');
    await expect(list).not.toContainText('Pessoa de ensaio');
  });
});
