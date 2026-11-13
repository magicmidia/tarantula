// Terminal remoto de ponta a ponta no NAVEGADOR (07-T17, DEC-135): a página real da WEB, o xterm.js real, a CSP real e o WebSocket de MESMA origem
// que passa por um proxy reverso (a topologia de produção) até um SERVER que fala o protocolo de 05-T7 e um "equipamento" de mentira
// (`support/terminal-fake.mjs`). Não prova as regras do SERVER (grant, papel, limites, isolamento): isso é o Rust (`tests/terminal_ws_e2e.rs`,
// com o SERVER real e um AGENT falso). Aqui: estados da tela, ticket no primeiro quadro, tráfego nos dois sentidos, consultas hostis sem resposta,
// sem reconexão, Origin falsificado recusado, teclado e acessibilidade.
import net from 'node:net';
import AxeBuilder from '@axe-core/playwright';
import { expect, test, type Page } from '@playwright/test';
import { PROXY_URL, SERVER_PORT, STATE_ADMIN } from './playwright.config';

const ASSET = '/organizations/org-e2e/assets/asset-e2e?tab=terminal';
const REASON = 'Investigar queda do enlace do equipamento';
const log = async () => (await (await fetch(`http://127.0.0.1:${SERVER_PORT}/__terminal-log`)).json()) as {
  hellos: number; rejected: number; input: string[]; acks: number; resize: { cols: number; rows: number } | null; closes: number; ends: string[];
};
const reset = () => fetch(`http://127.0.0.1:${SERVER_PORT}/__terminal-log`, { method: 'DELETE' });
const screen = (page: Page) => page.locator('.t9-body .xterm-rows');

test.describe('terminal remoto pelo navegador (proxy reverso de mesma origem)', () => {
  test.use({ storageState: STATE_ADMIN, baseURL: PROXY_URL });
  test.setTimeout(60_000);
  test.beforeEach(async ({ page }) => {
    await reset();
    page.on('pageerror', (error) => console.log('PAGEERROR', error.message));
    page.on('console', (message) => { if (message.type() === 'error') console.log('CONSOLE', message.text()); });
  });

  async function openSession(page: Page) {
    await page.addInitScript(() => {
      // Instrumento: nenhuma escrita programática na área de transferência (W9-2).
      const w = window as unknown as { __clip: string[] };
      w.__clip = [];
      const clip = navigator.clipboard;
      if (clip) clip.writeText = async (text: string) => { w.__clip.push(String(text)); };
    });
    await page.goto(ASSET);
    await page.locator('#t9-reason').fill(REASON);
    await page.getByRole('button', { name: 'Abrir terminal' }).click();
    await expect(screen(page)).toContainText('ensaio-sw-01#', { timeout: 20_000 });
    await expect(page.locator('.t9-bar')).toContainText('sessão auditada #');
  }

  async function type(page: Page, text: string) {
    await page.locator('.t9-body .xterm').click();
    await page.keyboard.type(text);
    await page.keyboard.press('Enter');
  }

  test('abre a sessão com o ticket no primeiro quadro, o tráfego vai e volta, redimensiona e encerra em ordem', async ({ page }) => {
    const urls: string[] = [];
    page.on('websocket', (socket) => urls.push(socket.url()));
    await openSession(page);
    // O WebSocket é de MESMA origem (a do proxy), no caminho do protocolo e SEM ticket na URL.
    expect(urls).toHaveLength(1);
    expect(urls[0]).toBe(`ws://${new URL(PROXY_URL).host}/api/v1/terminal/ws`);
    expect((await log()).hellos).toBe(1);
    await expect(page.locator('.t9-bar')).toContainText('Leitura declarada pelo administrador');
    await expect(page.getByText('Ativa', { exact: true })).toBeVisible();

    await type(page, 'show clock');
    await expect(screen(page)).toContainText('% comando de ensaio: show clock');
    // O equipamento recebeu exatamente o que foi digitado (nenhuma resposta do emulador, nenhum byte a mais).
    expect((await log()).input.join('')).toBe('show clock\r');
    await expect.poll(async () => (await log()).resize).not.toBeNull();
    await expect.poll(async () => (await log()).acks).toBeGreaterThan(0); // o `ack` volta o crédito depois que o emulador consumiu

    await page.getByRole('button', { name: 'Encerrar', exact: true }).click();
    await expect(page.locator('.t9-end')).toContainText('Sessão encerrada por você.');
    await expect(page.getByRole('button', { name: 'Abrir nova sessão' })).toBeVisible();
    expect((await log()).ends).toEqual(['user_closed']);
  });

  test('saída hostil: consultas do emulador sem resposta, nenhum link, título intacto e área de transferência nunca escrita', async ({ page }) => {
    await openSession(page);
    const title = await page.title();
    await type(page, 'hostile');
    await expect(screen(page)).toContainText('saída hostil impressa');
    await page.waitForTimeout(500); // tempo de uma resposta indevida sair, se saísse
    // Controle positivo: o que a pessoa digitou chegou; negativo: NADA mais (sem ESC, sem resposta a DA1/DSR/OSC 52).
    const input = (await log()).input.join('');
    expect(input).toBe('hostile\r');
    expect(input).not.toContain('\x1b');
    expect(await page.title()).toBe(title);
    expect(await page.locator('.t9-body a').count()).toBe(0);
    expect(await page.evaluate(() => (window as unknown as { __clip: string[] }).__clip.length)).toBe(0);
    // A saída que NÃO é consulta continua desenhada (o filtro não engole texto).
    await expect(screen(page)).toContainText('clique aqui');
  });

  test('o fim pelo SERVER mostra o motivo e NÃO reconecta nem reenvia nada', async ({ page }) => {
    await openSession(page);
    await type(page, 'expire');
    await expect(page.locator('.t9-end')).toContainText('a duração máxima foi atingida');
    await page.waitForTimeout(1500);
    const seen = await log();
    expect(seen.hellos).toBe(1); // nenhuma reconexão automática (W9-5)
    expect(seen.input.join('')).toBe('expire\r'); // nada digitado depois do fim foi reenviado
    // Nova sessão é novo pedido, novo ticket e motivo preenchido de novo.
    await page.getByRole('button', { name: 'Abrir nova sessão' }).click();
    await expect(page.getByRole('button', { name: 'Abrir terminal' })).toBeVisible();
  });

  test('sair da aba encerra a sessão no SERVER (não há retomada)', async ({ page }) => {
    await openSession(page);
    await page.getByRole('tab', { name: 'Cadastro' }).click();
    await expect.poll(async () => (await log()).ends.length, { timeout: 10_000 }).toBeGreaterThan(0);
    expect((await log()).hellos).toBe(1);
  });

  test('saída grande: o emulador consome e devolve o crédito (ack) sem travar a sessão', async ({ page }) => {
    await openSession(page);
    await type(page, 'burst');
    await expect(screen(page)).toContainText('0123456789abcdef', { timeout: 20_000 });
    await expect.poll(async () => (await log()).acks, { timeout: 10_000 }).toBeGreaterThan(0);
    await type(page, 'show clock');
    await expect(screen(page)).toContainText('% comando de ensaio: show clock'); // segue respondendo depois da rajada
  });

  test('indisponível por motivo do SERVER: sem botão de abrir, com o texto certo (offline, sem permissão, sem credencial)', async ({ page }) => {
    for (const [asset, text] of [
      ['asset-offline', 'O AGENT deste ativo está offline'],
      ['asset-noperm', /permiss/i],
      ['asset-nocred', /credencial/i],
    ] as const) {
      await page.goto(`/organizations/org-e2e/assets/${asset}?tab=terminal`);
      const state = page.locator('.state[data-reason]');
      await expect(state).toBeVisible();
      await expect(state).toContainText(text);
      await expect(page.getByRole('button', { name: 'Abrir terminal' })).toHaveCount(0);
    }
  });

  test('motivo curto não abre: o erro aparece no campo e nada é pedido ao SERVER', async ({ page }) => {
    await page.goto(ASSET);
    await page.locator('#t9-reason').fill('curto');
    await page.getByRole('button', { name: 'Abrir terminal' }).click();
    await expect(page.locator('#t9-reason-error')).toContainText('de 10 a 500');
    expect((await log()).hellos).toBe(0);
  });

  test('teclado e acessibilidade da sessão ativa: "Sair do foco", região de estado, nenhuma violação do axe', async ({ page }) => {
    await openSession(page);
    await page.keyboard.press('Tab'); // o terminal captura Tab: o foco continua nele
    await expect(page.locator('.t9-body .xterm-helper-textarea')).toBeFocused();
    await page.getByRole('button', { name: 'Sair do foco' }).click();
    await expect(page.locator('.t9-body .xterm-helper-textarea')).not.toBeFocused();
    await expect(page.locator('[role="status"][aria-live="polite"]').first()).toBeAttached();
    const axe = await new AxeBuilder({ page }).include('.t9-card').analyze();
    expect(axe.violations.map((v) => `${v.id}: ${v.nodes.map((n) => n.target.join(' ')).join(', ')}`)).toEqual([]);
  });

  test('o Origin de outra página é recusado no aperto, antes de qualquer sessão', async () => {
    const attempt = (origin: string | null) => new Promise<string>((resolve) => {
      const { hostname, port } = new URL(PROXY_URL);
      const socket = net.connect(Number(port), hostname, () => {
        socket.write(['GET /api/v1/terminal/ws HTTP/1.1', `Host: ${hostname}:${port}`, 'Connection: Upgrade', 'Upgrade: websocket', 'Sec-WebSocket-Key: dGhlIHNhbXBsZSBub25jZQ==',
          'Sec-WebSocket-Version: 13', 'Sec-WebSocket-Protocol: tarantula.terminal.v1', ...(origin ? [`Origin: ${origin}`] : []), '', ''].join('\r\n'));
      });
      let head = '';
      socket.on('data', (chunk) => { head += chunk.toString('latin1'); socket.destroy(); });
      socket.on('close', () => resolve(head.split('\r\n')[0]));
    });
    // Controle: o Origin da instalação abre (101); a página de outra origem, o `null` e a ausência de Origin, não.
    expect(await attempt(PROXY_URL)).toContain('101');
    for (const origin of ['http://evil.example.net', 'null', null]) expect(await attempt(origin)).toContain('403');
    expect((await log()).hellos).toBe(0);
    expect((await log()).rejected).toBe(3);
  });
});
