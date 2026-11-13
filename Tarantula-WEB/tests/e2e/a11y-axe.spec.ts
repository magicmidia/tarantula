// Varredura axe-core (07-T13, DEC-134): regras WCAG 2.0/2.1 níveis A e AA (sem boas práticas). Falha em impacto serious/critical;
// moderate/minor são contados e informados, sem falhar. Ferramenta de teste; não é código de produto.
// Exceções: regra + rota + seletor exatos, com justificativa; sem ocorrência na varredura, o teste falha pedindo para apagá-las.
import { AxeBuilder } from '@axe-core/playwright';
import { expect, test, type Page } from '@playwright/test';
import { BASE_URL, STATE_ADMIN, STATE_LEITOR } from './playwright.config';
import { crawl } from './support/guard';

type AxeNode = { target: string; html: string };
type AxeViolation = { id: string; impact: string | null | undefined; nodes: AxeNode[] };
export type AxeException = { rule: string; route: RegExp; target: string; reason: string };
export type Judgement = { failures: string[]; moderate: number; minor: number; used: Set<AxeException> };

const BLOCKING = new Set(['serious', 'critical']);

/**
 * Exceções (dívida declarada, não permissão). Cada uma casa regra, rota e seletor exatos; se a ocorrência some, o teste falha pedindo
 * para apagá-la. Vazia até a primeira varredura registrar achado que precise de exceção; achados reais não entram aqui.
 */
export const AXE_DEBT: AxeException[] = [];

/** Roda axe com as regras WCAG A/AA (boas práticas desligadas) e devolve violações com seletor e trecho HTML. */
export async function axeScan(page: Page): Promise<AxeViolation[]> {
  const results = await new AxeBuilder({ page }).withTags(['wcag2a', 'wcag2aa', 'wcag21aa']).analyze();
  return results.violations.map((v) => ({
    id: v.id,
    impact: v.impact,
    nodes: v.nodes.map((n) => ({ target: n.target.map((t) => String(t)).join(' '), html: n.html.slice(0, 160) })),
  }));
}

/** Aplica as exceções a uma página: falhas são os nós serious/critical sem exceção; moderate/minor só contam. Função pura. */
export function judge(path: string, violations: AxeViolation[], debt: AxeException[]): Judgement {
  const out: Judgement = { failures: [], moderate: 0, minor: 0, used: new Set() };
  for (const v of violations) {
    for (const node of v.nodes) {
      if (v.impact === 'moderate' || v.impact === 'minor') out[v.impact] += 1;
      const exception = debt.find((d) => d.rule === v.id && d.route.test(path) && d.target === node.target);
      if (exception) out.used.add(exception);
      else if (BLOCKING.has(v.impact ?? '')) out.failures.push(`${path} [${v.id}] ${v.impact} ${node.target} ${node.html}`);
    }
  }
  return out;
}

/** Espera o fim do carregamento (opacidade 65% de aria-busy) e a transição de 150 ms, como os demais guardas de contraste. */
async function settle(page: Page): Promise<void> {
  await page.waitForFunction(() => !document.querySelector('[aria-busy="true"]'), null, { timeout: 5_000 }).catch(() => {});
  await page.waitForTimeout(400);
}

test.describe('controle da varredura (acusa o defeito plantado e aceita o correto)', () => {
  test('acusa imagem sem alt e botão sem nome (serious/critical)', async ({ page }) => {
    await page.setContent('<!doctype html><html lang="pt-BR"><head><title>Tela</title></head><body><main><h1>Tela</h1><img src="data:,"><button type="button"></button></main></body></html>');
    const found = judge('/', await axeScan(page), []).failures.join('\n');

    expect(found, 'não acusou image-alt').toContain('[image-alt] critical');
    expect(found, 'não acusou button-name').toContain('[button-name] critical');
  });

  test('aceita a página limpa (nenhuma violação WCAG A/AA)', async ({ page }) => {
    await page.setContent('<!doctype html><html lang="pt-BR"><head><title>Tela</title></head><body><main><h1>Tela</h1><label for="a">Nome</label><input id="a" name="a"><button type="button">Salvar</button><img src="data:," alt="Logotipo"></main></body></html>');

    expect((await axeScan(page)).map((v) => v.id)).toEqual([]);
  });

  test('a exceção vale só para a regra, a rota e o seletor declarados', async () => {
    const violation: AxeViolation = { id: 'color-contrast', impact: 'serious', nodes: [{ target: '.dica', html: '<p class="dica">x</p>' }] };
    const debt: AxeException = { rule: 'color-contrast', route: /^\/login$/, target: '.dica', reason: 'controle' };

    expect(judge('/login', [violation], [debt]).failures).toEqual([]);
    expect(judge('/login', [violation], [debt]).used.has(debt)).toBe(true);
    expect(judge('/', [violation], [debt]).failures, 'exceção vale fora da rota').toHaveLength(1);
    expect(judge('/login', [{ ...violation, nodes: [{ target: '.outro', html: '' }] }], [debt]).failures, 'exceção vale para outro seletor').toHaveLength(1);
    expect(judge('/login', [{ ...violation, id: 'button-name' }], [debt]).failures, 'exceção vale para outra regra').toHaveLength(1);
  });

});

test.describe('controle vivo (página real, como administrador)', () => {
  test.use({ storageState: STATE_ADMIN });

  test('imagem sem alt plantada em página real é acusada', async ({ page }) => {
    await page.goto(`${BASE_URL}/`);
    await page.locator('main#conteudo').waitFor({ state: 'visible' });
    await page.evaluate(() => document.querySelector('main')!.append(Object.assign(document.createElement('img'), { src: 'data:,' })));

    expect(judge('/', await axeScan(page), []).failures.join('\n')).toContain('[image-alt] critical');
  });
});

for (const [role, state] of [['administrador global', STATE_ADMIN], ['leitor', STATE_LEITOR]] as const) {
  for (const theme of ['light', 'dark'] as const) {
    test.describe(`varredura axe: ${role}, tema ${theme}`, () => {
      test.use({ storageState: state, colorScheme: theme });

      test('toda página navegável passa em WCAG A/AA sem serious/critical', async ({ page, context }) => {
        await context.addInitScript((value) => { try { window.localStorage.setItem('tarantula-theme', value); } catch { /* sem armazenamento */ } }, theme);
        const failures: string[] = [];
        const used = new Set<AxeException>();
        let moderate = 0;
        let minor = 0;
        let screens = 0;
        const visited = await crawl(page, new URL(BASE_URL).origin, async (url) => {
          await settle(page);
          const result = judge(new URL(url).pathname, await axeScan(page), AXE_DEBT);
          screens += 1;
          failures.push(...result.failures);
          result.used.forEach((item) => used.add(item));
          moderate += result.moderate;
          minor += result.minor;
        });
        console.log(`[axe ${role} ${theme}] ${visited.length} páginas, ${screens} telas (com abas): moderate=${moderate} minor=${minor} (nós; não falham)`);

        expect(visited.length).toBeGreaterThanOrEqual(8);
        expect(await page.evaluate(() => document.documentElement.dataset.theme), 'o tema pedido não foi aplicado').toBe(theme);
        expect([...new Set(failures)], 'violações serious/critical sem exceção declarada').toEqual([]);
        // Exceção sem ocorrência é exceção obsoleta: apague-a quando o achado for corrigido.
        for (const debt of AXE_DEBT) expect(used.has(debt), `exceção obsoleta: ${debt.reason}`).toBe(true);
      });
    });
  }
}

for (const theme of ['light', 'dark'] as const) {
  test.describe(`varredura axe: tela de entrada, tema ${theme}`, () => {
    test.use({ colorScheme: theme });

    test('a tela de entrada passa em WCAG A/AA sem serious/critical', async ({ page, context }) => {
      await context.addInitScript((value) => { try { window.localStorage.setItem('tarantula-theme', value); } catch { /* sem armazenamento */ } }, theme);
      await page.goto('/login');
      await page.locator('#username').waitFor();
      await settle(page);
      const result = judge('/login', await axeScan(page), AXE_DEBT);
      // Informativo: nós que o axe não conseguiu decidir (ex.: fundo indeterminado). Não é aprovação.
      const incomplete = await new AxeBuilder({ page }).withTags(['wcag2a', 'wcag2aa', 'wcag21aa']).analyze();
      const undecided = incomplete.incomplete.filter((v) => v.id === 'color-contrast').reduce((n, v) => n + v.nodes.length, 0);
      console.log(`[axe login ${theme}] moderate=${result.moderate} minor=${result.minor} (nós; não falham); color-contrast indecidido=${undecided}`);

      expect(result.failures, 'violações serious/critical sem exceção declarada').toEqual([]);
      for (const debt of AXE_DEBT.filter((item) => item.route.test('/login'))) expect(result.used.has(debt), `exceção obsoleta: ${debt.reason}`).toBe(true);
    });
  });
}
