// Fluxos de prova fresca ponta a ponta no navegador (07-T18/T21): Configurações > Manutenção (ligar e desligar), Organizações (segundo fator obrigatório) e
// Segurança (desligar e religar o próprio segundo fator), com sucesso, prova errada (403) e revisão velha (412). Antes só havia PHPUnit com Http::fake.
// O SERVER é o falso (support/conta-fake.mjs): estado em memória, If-Match e a prova que serve ao fator da conta. NÃO prova a regra do SERVER real.
// Cada teste entra com a própria sessão (o armazenamento compartilhado dos outros guardas não é tocado) e zera o estado do SERVER falso.
// Em todos: a prova (senha ou código) nunca aparece em URL, armazenamento do navegador, HTML da página nem corpo de resposta ao navegador.
import { expect, test, type Page } from '@playwright/test';
import { BASE_URL, SERVER_PORT } from './playwright.config';
import { CODE, PASSWORD, totp } from './support/conta-fake.mjs';

const SERVER = `http://127.0.0.1:${SERVER_PORT}`;
const WRONG_CODE = '000000';
const WRONG_PASSWORD = 'senha-errada-de-ensaio';

test.use({ storageState: { cookies: [], origins: [] } });

async function ensaio(action: string): Promise<void> {
  const response = await fetch(`${SERVER}/__ensaio/${action}`, { method: 'POST' });
  expect(response.status, `controle ${action}`).toBe(200);
}

async function entrar(page: Page, mfaOn: boolean): Promise<void> {
  await page.goto(`${BASE_URL}/login`);
  await page.locator('#username').fill('admin');
  await page.locator('#password').fill(PASSWORD);
  if (mfaOn) await page.locator('#totp').fill(CODE);
  await page.getByRole('button', { name: 'Entrar' }).click();
  await page.waitForURL(`${BASE_URL}/`, { timeout: 30_000 });
}

const escape = (text: string) => text.replace(/[.*+?^${}()|[\]\\]/g, '\\$&');
const standalone = (value: string) => new RegExp(`(?<![0-9A-Za-z])${escape(value)}(?![0-9A-Za-z])`);

/** Registra o que o navegador pediu e recebeu; `semVazamento` confere que nenhuma prova ficou em URL, armazenamento, HTML nem corpo de resposta. */
function vigiar(page: Page) {
  const urls: string[] = [];
  const bodies: Promise<string>[] = [];
  page.on('request', (request) => { urls.push(request.url()); });
  page.on('response', (response) => {
    const type = response.request().resourceType();
    if (response.url().startsWith(BASE_URL) && ['document', 'xhr', 'fetch'].includes(type)) bodies.push(response.text().catch(() => '')); // redirecionamento não tem corpo
  });
  return async (proofs: string[], where: string) => {
    await page.waitForLoadState('networkidle');
    const storage = await page.evaluate(() => JSON.stringify([{ ...window.localStorage }, { ...window.sessionStorage }]));
    const html = await page.content();
    const sink = { url: [page.url(), ...urls].join('\n'), storage, html, response: (await Promise.all(bodies)).join('\n') };
    for (const proof of proofs) {
      for (const [name, text] of Object.entries(sink)) expect(standalone(proof).test(text), `${where}: a prova ${proof.length === 6 ? 'de 6 dígitos' : 'da senha'} apareceu em ${name}`).toBe(false);
    }
  };
}

const maintenance = (page: Page) => ({
  pill: page.getByRole('status').filter({ hasText: /Escritas (liberadas|bloqueadas)/ }),
  revision: page.locator('dl.v4-stats div').filter({ hasText: 'Revisão' }).locator('dd'),
  dialog: (title: string) => page.getByRole('dialog', { name: title }),
});

for (const factor of ['code', 'password'] as const) {
  test.describe(`manutenção: ligar e desligar com ${factor === 'code' ? 'código (fator ligado)' : 'senha (fator desligado)'}`, () => {
    const mfaOn = factor === 'code';
    const proofLabel = mfaOn ? 'Código TOTP' : 'Senha atual';
    const right = mfaOn ? CODE : PASSWORD;
    const wrong = mfaOn ? WRONG_CODE : WRONG_PASSWORD;

    test.beforeEach(async () => { await ensaio('reset'); if (!mfaOn) await ensaio('mfa-off'); });

    test('liga e desliga; prova errada (403) e revisão velha (412) mostram o texto próprio sem mudar o estado nem vazar a prova', async ({ page }) => {
      const check = vigiar(page);
      await entrar(page, mfaOn);
      await page.goto(`${BASE_URL}/settings/maintenance`);
      const ui = maintenance(page);
      await expect(ui.pill).toContainText('Desligado');
      await expect(ui.revision).toHaveText('1');

      // Prova errada: 403 `reauthentication_failed`.
      await page.getByRole('button', { name: 'Ligar o modo manutenção…' }).click();
      let dialog = ui.dialog('Ligar o modo manutenção');
      await dialog.getByLabel('Digite LIGAR para confirmar').fill('LIGAR');
      await dialog.getByLabel(proofLabel).fill(wrong);
      await dialog.getByRole('button', { name: 'Ligar a manutenção', exact: true }).click();
      await expect(dialog.getByText(mfaOn ? 'O código TOTP está incorreto ou já foi usado. O modo manutenção não foi alterado.' : 'A senha atual está incorreta. O modo manutenção não foi alterado;')).toBeVisible();
      await expect(dialog, 'o diálogo continua aberto').toBeVisible();
      await expect(dialog.getByLabel(proofLabel), 'a prova errada não fica no campo').toHaveValue('');
      await expect(ui.pill, 'o estado não foi apagado nem alterado').toContainText('Desligado');
      await expect(ui.revision).toHaveText('1');
      await check([wrong, right], 'depois da prova errada');

      // Revisão velha: outra pessoa mudou o estado entre a leitura e o envio (412).
      await ensaio('bump-maintenance');
      await dialog.getByLabel(proofLabel).fill(right);
      await dialog.getByRole('button', { name: 'Ligar a manutenção', exact: true }).click();
      await expect(dialog.getByText('O estado mudou desde que você o abriu. O estado abaixo foi atualizado: confira e tente de novo. Nada foi alterado.')).toBeVisible();
      await expect(ui.pill).toContainText('Desligado');
      await expect(ui.revision, 'a tela releu a revisão nova').toHaveText('2');
      await expect(dialog.getByLabel(proofLabel)).toHaveValue('');
      await check([wrong, right], 'depois da revisão velha');

      // Sucesso: o diálogo fecha, o estado muda na tela e persiste no SERVER.
      await dialog.getByLabel(proofLabel).fill(right);
      await dialog.getByRole('button', { name: 'Ligar a manutenção', exact: true }).click();
      await expect(dialog).toBeHidden();
      await expect(page.getByText('Modo manutenção ligado pelo SERVER: toda escrita está bloqueada até você desligá-lo.')).toBeVisible();
      await expect(ui.pill).toContainText('Ligado');
      await expect(ui.pill).toContainText('Escritas bloqueadas');
      await expect(ui.revision).toHaveText('3');
      await expect(page.getByRole('button', { name: 'Desligar o modo manutenção…' })).toBeVisible();
      await page.reload();
      await expect(ui.pill, 'o estado vem do SERVER, não da tela').toContainText('Ligado');
      await check([wrong, right], 'depois de ligar');

      // Desliga.
      await page.getByRole('button', { name: 'Desligar o modo manutenção…' }).click();
      dialog = ui.dialog('Desligar o modo manutenção');
      await dialog.getByLabel('Digite DESLIGAR para confirmar').fill('DESLIGAR');
      await dialog.getByLabel(proofLabel).fill(right);
      await dialog.getByRole('button', { name: 'Desligar a manutenção', exact: true }).click();
      await expect(dialog).toBeHidden();
      await expect(page.getByText('Modo manutenção desligado pelo SERVER: as escritas voltaram.')).toBeVisible();
      await expect(ui.pill).toContainText('Desligado');
      await expect(ui.revision).toHaveText('4');
      await page.reload();
      await expect(ui.pill).toContainText('Desligado');
      await check([wrong, right], 'depois de desligar');
    });
  });
}

test.describe('organizações: segundo fator obrigatório', () => {
  test.beforeEach(async () => { await ensaio('reset'); });

  test('liga e desliga com o código; prova errada (403) e revisão velha (412) mostram o texto próprio sem mudar o estado nem vazar a prova', async ({ page }) => {
    page.on('dialog', (dialog) => { void dialog.accept(); }); // a confirmação nativa de LIGAR
    const check = vigiar(page);
    await entrar(page, true);
    await page.goto(`${BASE_URL}/settings/organizations`);
    const toggle = page.getByRole('switch', { name: 'Segundo fator obrigatório na organização Organização de ensaio' });
    const proof = page.getByLabel('Código do autenticador');
    const hint = page.getByText(/Segundo fator (obrigatório|opcional) · revisão/);
    const alert = page.getByRole('alert').filter({ hasText: /Nada foi alterado|alterada por outra pessoa/ });
    await expect(toggle).not.toBeChecked();
    await expect(hint).toContainText('Segundo fator opcional · revisão 1');

    // Prova errada.
    await proof.fill(WRONG_CODE);
    await toggle.click({ force: true }); // o input fica sob a trilha estilizada do interruptor
    await expect(alert).toHaveText('O código (ou a senha) está errado ou já foi usado. Nada foi alterado.');
    await expect(toggle).not.toBeChecked();
    await expect(proof, 'a prova errada não fica no campo').toHaveValue('');
    await expect(hint).toContainText('Segundo fator opcional · revisão 1');
    await check([WRONG_CODE, CODE], 'depois da prova errada');

    // Revisão velha.
    await ensaio('bump-policy');
    await proof.fill(CODE);
    await toggle.click({ force: true });
    await expect(alert).toHaveText('A política foi alterada por outra pessoa desde a leitura. O estado abaixo foi atualizado; revise e aplique novamente.');
    await expect(toggle).not.toBeChecked();
    await expect(hint, 'a tela releu a revisão nova').toContainText('Segundo fator opcional · revisão 2');
    await check([WRONG_CODE, CODE], 'depois da revisão velha');

    // Liga.
    await proof.fill(CODE);
    await toggle.click({ force: true });
    await expect(toggle).toBeChecked();
    await expect(hint).toContainText('Segundo fator obrigatório · revisão 3');
    await expect(page.getByText('Segundo fator obrigatório na organização, conforme o SERVER.')).toBeVisible();
    await expect(proof).toHaveValue('');
    await page.reload();
    await expect(toggle, 'o estado vem do SERVER').toBeChecked();
    await check([WRONG_CODE, CODE], 'depois de ligar');

    // Desliga.
    await proof.fill(CODE);
    await toggle.click({ force: true });
    await expect(toggle).not.toBeChecked();
    await expect(hint).toContainText('Segundo fator opcional · revisão 4');
    await expect(page.getByText('Segundo fator opcional na organização, conforme o SERVER.')).toBeVisible();
    await page.reload();
    await expect(toggle).not.toBeChecked();
    await check([WRONG_CODE, CODE], 'depois de desligar');
  });
});

test.describe('perfil (Configurações > Segurança): o próprio segundo fator', () => {
  test.beforeEach(async () => { await ensaio('reset'); });

  test('desliga com senha e código e religa com um autenticador novo; erros não mudam o estado; o segredo novo só aparece até ligar', async ({ page }) => {
    const check = vigiar(page);
    await entrar(page, true);
    await page.goto(`${BASE_URL}/settings/security`);
    await expect(page.getByRole('button', { name: 'Desligar o segundo fator' })).toBeVisible();

    // Desligar com senha errada e depois com a certa.
    await page.locator('#mfa-off-password').fill(WRONG_PASSWORD);
    await page.locator('#mfa-off-totp').fill(CODE);
    await page.getByRole('button', { name: 'Desligar o segundo fator' }).click();
    await expect(page.getByRole('alert').filter({ hasText: 'A senha ou o código está incorreto.' })).toBeVisible();
    await expect(page.locator('#mfa-off-password'), 'a senha errada não fica no campo').toHaveValue('');
    await expect(page.locator('#mfa-off-totp')).toHaveValue('');
    await expect(page.getByRole('button', { name: 'Desligar o segundo fator' }), 'continua ligado').toBeVisible();
    await check([WRONG_PASSWORD, PASSWORD, CODE], 'depois do erro ao desligar');

    await page.locator('#mfa-off-password').fill(PASSWORD);
    await page.locator('#mfa-off-totp').fill(CODE);
    await page.getByRole('button', { name: 'Desligar o segundo fator' }).click();
    await expect(page.getByText('Segundo fator desligado. As outras sessões da sua conta foram encerradas; daqui em diante o login pede só a senha.')).toBeVisible();
    await expect(page.getByRole('button', { name: 'Validar e ligar o segundo fator' })).toBeVisible();
    await expect(page.getByRole('button', { name: 'Desligar o segundo fator' })).toHaveCount(0);
    await check([WRONG_PASSWORD, PASSWORD, CODE], 'depois de desligar');

    // Religar: o segredo novo aparece uma vez; um código que não prova esse segredo é recusado sem trocá-lo.
    const secret = (await page.locator('#mfa-on-secret').innerText()).trim();
    expect(secret).toMatch(/^[A-Z2-7]{32}$/);
    await page.locator('#mfa-on-password').fill(PASSWORD);
    await page.locator('#mfa-on-totp').fill(WRONG_CODE);
    await page.getByRole('button', { name: 'Validar e ligar o segundo fator' }).click();
    await expect(page.getByRole('alert').filter({ hasText: 'A senha ou o código está incorreto.' })).toBeVisible();
    await expect(page.locator('#mfa-on-secret'), 'a falha não troca o segredo já cadastrado no autenticador').toHaveText(secret);
    await expect(page.locator('#mfa-on-totp')).toHaveValue('');

    await page.locator('#mfa-on-password').fill(PASSWORD);
    await page.locator('#mfa-on-totp').fill(totp(secret));
    await page.getByRole('button', { name: 'Validar e ligar o segundo fator' }).click();
    await expect(page.getByText('Segundo fator ligado com o novo autenticador. As outras sessões da sua conta foram encerradas; o próximo login pede o código.')).toBeVisible();
    await expect(page.getByRole('button', { name: 'Desligar o segundo fator' })).toBeVisible();
    await expect(page.getByRole('button', { name: 'Validar e ligar o segundo fator' })).toHaveCount(0);
    await page.reload();
    await expect(page.getByRole('button', { name: 'Desligar o segundo fator' }), 'o estado vem do SERVER').toBeVisible();
    await check([WRONG_PASSWORD, PASSWORD, CODE, secret, totp(secret)], 'depois de religar (segredo e código novos não ficam na página)');
  });
});
