// Guarda 07-T13 (roadmap 5.2, DEC-113): percorre toda página navegável como administrador global e como leitor e falha se encontrar
// "Em breve", "Coming soon", TODO, lorem ipsum, navegação inerte (aria-disabled sem justificativa, link sem destino) ou dado do mockup.
// Tem controle positivo (planta o proibido e exige que seja acusado) e lista de exceções curta, justificada e conferida contra obsolescência.
import { expect, test, type Page } from '@playwright/test';
import { BASE_URL, STATE_ADMIN, STATE_LEITOR } from './playwright.config';
import { KNOWN_DEBT, collectTexts, crawl, hitsIn, inertNavigation, isDebt, type Hit } from './support/guard';

test.describe('controle do guarda (o guarda acusa o plantado e aceita o limpo)', () => {
  async function scan(page: Page): Promise<{ hits: Hit[]; inert: string[] }> {
    return { hits: hitsIn(await collectTexts(page), 'http://x.invalid/'), inert: await inertNavigation(page) };
  }

  test('acusa texto, atributo e dado do mockup plantados e navegação inerte', async ({ page }) => {
    await page.setContent(`<!doctype html><html lang="pt-BR"><head><title>Tela</title></head><body>
      <nav><a role="link" aria-disabled="true">Alertas <span>Em breve</span></a><a>Sem destino</a></nav>
      <main><p>Coming soon</p><p>TODO ligar</p><p>Lorem ipsum dolor</p><p>core-sw-01 e Ana Souza</p>
      <input aria-label="Buscar (em breve)" placeholder="Pesquisar"></main></body></html>`);
    const { hits, inert } = await scan(page);
    const kinds = new Set(hits.map((hit) => hit.kind));

    for (const expected of ['em breve', 'coming soon', 'TODO', 'lorem ipsum', 'core-sw-01', 'Ana Souza']) expect(kinds, `não acusou ${expected}`).toContain(expected);
    expect(inert.join('|')).toContain('aria-disabled sem justificativa');
    expect(inert.join('|')).toContain('link de navegação sem destino');
    // Sem exceção nenhuma: o "Em breve" do selo e o rótulo "Buscar (em breve)" são violação.
    expect(hits.filter((hit) => !isDebt(hit) && hit.kind === 'em breve').length).toBeGreaterThan(1);
  });

  test('aceita a página limpa e o item desabilitado por organização (selo Selecione com dica)', async ({ page }) => {
    await page.setContent(`<!doctype html><html lang="pt-BR"><head><title>Tela</title></head><body>
      <nav><a href="/">Visão geral</a><span aria-disabled="true" role="link" title="Selecione uma organização">Retenção<span>Selecione</span></span></nav>
      <main><p>Nenhum dispositivo cadastrado.</p></main></body></html>`);
    const { hits, inert } = await scan(page);

    expect(hits).toEqual([]);
    expect(inert).toEqual([]);
  });

  test('uma exceção declarada só vale para a sua frase e a sua rota', async () => {
    // O mecanismo de exceção continua testado com uma dívida de mentira: a lista real está vazia (a busca global é real, 07-T15).
    const debts = [{ kind: 'em breve', text: /^Selo de teste$/, onlyPath: /^\/qualquer$/, reason: 'dívida de teste' }];
    const declared: Hit = { kind: 'em breve', text: 'Selo de teste', url: 'http://x.invalid/qualquer' };

    expect(isDebt(declared, debts)).toBe(true);
    expect(isDebt({ ...declared, url: 'http://x.invalid/outra' }, debts)).toBe(false);
    expect(isDebt({ ...declared, text: 'Em breve' }, debts)).toBe(false);
    expect(isDebt({ ...declared, kind: 'core-sw-01' }, debts)).toBe(false);
    // Sem exceção na lista real: o "Em breve" da busca e o dos KPIs são violação.
    expect(isDebt({ kind: 'em breve', text: 'Buscar (em breve)', url: 'http://x.invalid/' })).toBe(false);
    expect(isDebt({ kind: 'em breve', text: 'Em breve · sem dados de alertas ainda', url: 'http://x.invalid/' })).toBe(false);
  });
});

for (const [role, state] of [['administrador global', STATE_ADMIN], ['leitor', STATE_LEITOR]] as const) {
  test.describe(`varredura das páginas como ${role}`, () => {
    test.use({ storageState: state });

    test('nenhuma página tem "em breve", enchimento, navegação inerte ou dado do mockup', async ({ page }) => {
      const hits: Hit[] = [];
      const inert: string[] = [];
      const visited = await crawl(page, new URL(BASE_URL).origin, async (url) => {
        hits.push(...hitsIn(await collectTexts(page), url));
        inert.push(...(await inertNavigation(page)).map((item) => `${new URL(url).pathname}: ${item}`));
      });

      console.log(`[${role}] ${visited.length} páginas: ${visited.join(' ')}`);
      // O percurso não pode passar vazio: telas principais alcançadas pela navegação.
      expect(visited.length, `páginas visitadas: ${visited.join(', ')}`).toBeGreaterThanOrEqual(8);
      for (const expected of ['/', '/settings/general', '/organizations/org-e2e/assets']) expect(visited, `rota não alcançada: ${expected}`).toContain(expected);

      const violations = hits.filter((hit) => !isDebt(hit)).map((hit) => `${new URL(hit.url).pathname} [${hit.kind}] ${hit.text}`);
      expect([...new Set(violations)], 'marcador de "em breve", enchimento ou dado do mockup na WEB').toEqual([]);
      expect([...new Set(inert)], 'navegação inerte').toEqual([]);

      // Exceção sem ocorrência é exceção obsoleta: o item foi corrigido e a exceção deve ser apagada (só o administrador vê a Visão geral completa).
      if (role === 'administrador global') {
        for (const debt of KNOWN_DEBT) expect(hits.some((hit) => hit.kind === debt.kind && debt.text.test(hit.text)), `exceção obsoleta: ${debt.reason}`).toBe(true);
      }
    });

    test('o controle vivo: texto plantado em página real é acusado', async ({ page }) => {
      await page.goto('/');
      await page.locator('main#conteudo').waitFor({ state: 'visible' });
      await page.evaluate(() => document.querySelector('main')!.append(Object.assign(document.createElement('p'), { textContent: 'Em breve: core-sw-01' })));

      const violations = hitsIn(await collectTexts(page), page.url()).filter((hit) => !isDebt(hit));
      expect(violations.map((hit) => hit.kind)).toEqual(expect.arrayContaining(['em breve', 'core-sw-01']));
    });
  });
}
