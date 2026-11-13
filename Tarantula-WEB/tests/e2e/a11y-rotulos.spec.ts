// Acessibilidade final (07-T13): rótulos, nomes acessíveis, landmarks, ids e referências ARIA em toda página navegável (sem axe-core; ver contrato).
import { expect, test } from '@playwright/test';
import { BASE_URL, STATE_ADMIN, STATE_LEITOR } from './playwright.config';
import { crawl } from './support/guard';
import { labelViolations } from './support/a11y';

test.describe('controle (a verificação acusa o defeito plantado e aceita o correto)', () => {
  test('acusa campo sem rótulo, botão sem nome, id duplicado, referência ARIA quebrada e página sem h1', async ({ page }) => {
    await page.setContent(`<!doctype html><html><head></head><body><main>
      <input name="a"><button type="button"><svg aria-hidden="true"></svg></button><p id="x"></p><p id="x"></p>
      <button aria-controls="nao-existe" aria-expanded="true" type="button">Abrir</button><div role="foo"></div><a href="#" tabindex="3">ir</a>
      <dialog></dialog><img src="data:,"><input aria-label="z" aria-describedby="falta"></main></body></html>`);
    const found = (await labelViolations(page)).join('\n');

    for (const expected of ['html sem lang', 'sem <title>', '0 <h1>', 'sem rótulo', 'sem nome acessível', 'id duplicado: x', 'aponta para #nao-existe', 'aria-describedby aponta para #falta', 'role inválido: foo', 'tabindex positivo', 'dialog', 'sem alt']) {
      expect(found, `não acusou: ${expected}`).toContain(expected);
    }
  });

  test('aceita o formulário correto', async ({ page }) => {
    await page.setContent(`<!doctype html><html lang="pt-BR"><head><title>Tela</title></head><body><a class="skip-link" href="#c">Ir</a><main id="c"><h1>Tela</h1>
      <label for="a">Nome</label><input id="a" name="a" aria-describedby="a-error"><button type="button" aria-label="Fechar"><svg aria-hidden="true"></svg></button>
      <button type="button" aria-controls="p" aria-expanded="false">Abrir</button><dialog aria-label="Diálogo"></dialog></main></body></html>`);

    expect(await labelViolations(page)).toEqual([]);
  });
});

test.describe('login (sem sessão)', () => {
  test('a tela de entrada tem rótulos e landmarks corretos', async ({ page }) => {
    await page.goto('/login');
    await page.locator('#username').waitFor();

    expect((await labelViolations(page)).filter((item) => !item.includes('<h1>') && !item.includes('<nav>'))).toEqual([]);
  });
});

for (const [role, state] of [['administrador global', STATE_ADMIN], ['leitor', STATE_LEITOR]] as const) {
  test.describe(`páginas como ${role}`, () => {
    test.use({ storageState: state });

    test('toda página navegável tem rótulos, nomes e referências ARIA corretos', async ({ page }) => {
      const found = new Set<string>();
      const visited = await crawl(page, new URL(BASE_URL).origin, async (url) => {
        for (const item of await labelViolations(page)) found.add(`${new URL(url).pathname}: ${item}`);
      });

      expect(visited.length).toBeGreaterThanOrEqual(8);
      expect([...found]).toEqual([]);
    });
  });
}
