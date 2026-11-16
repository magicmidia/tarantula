// Captura as telas do ambiente de desenvolvimento local (`dev_up.py shots`). Usa o Playwright já instalado em Tarantula-WEB (sem dependência nova).
// Entrada: o caminho de um JSON de configuração (sem segredos). Credenciais só por variável de ambiente (SHOTS_*), nunca impressas.
// Saída: PNG em `out` e `results.json` (um registro por tela/aba) para o `dev_shots.py` montar o relatório.
import { createRequire } from 'node:module';
import fs from 'node:fs';
import path from 'node:path';

const cfg = JSON.parse(fs.readFileSync(process.argv[2], 'utf8'));
const { chromium } = createRequire(path.join(cfg.web_dir, 'package.json'))('@playwright/test');
const VIEWPORT = { width: 1440, height: 900 };
// Estado vazio = LINHA que começa assim (frase com "nenhum" no meio, ou "8 sem dados suficientes", não é tela vazia). Aviso = a tela diz que não conseguiu.
const EMPTY = /^(nenhum[a]?s?\b|sem (dados|registros|itens|resultados)\b|ainda não (há|existe)|nada (a|para) (exibir|mostrar))/i;
const WARN = /não foi possível|serviço indispon[ií]vel|indispon[ií]vel no momento|erro ao (carregar|consultar)|não consegu/i;

const slug = (text) => text.normalize('NFD').replace(/[̀-ͯ]/g, '').toLowerCase().replace(/[^a-z0-9]+/g, '-').replace(/^-|-$/g, '').slice(0, 40) || 'x';
const sleep = (ms) => new Promise((resolve) => setTimeout(resolve, ms));

async function login(browser, user, password, totp) {
  const context = await browser.newContext({ viewport: VIEWPORT, locale: 'pt-BR' });
  const page = await context.newPage();
  await page.goto(`${cfg.base}/login`, { waitUntil: 'domcontentloaded', timeout: 60000 });
  await page.fill('#username', user);
  await page.fill('#password', password);
  if (totp) await page.fill('#totp', totp);
  await Promise.all([page.waitForURL((url) => !url.pathname.startsWith('/login'), { timeout: 90000 }), page.click('button[type=submit]')])
    .catch(async () => {
      const text = (await page.locator('main').innerText().catch(() => '')).replace(/\s+/g, ' ').slice(0, 200);
      throw new Error(`login de ${user} não concluiu: ${text}`);
    });
  return { context, page };
}

function watch(page) {
  const state = { console: [], http: [], current: null };
  page.on('console', (m) => { if (m.type() === 'error') state.console.push(m.text().slice(0, 300)); });
  page.on('pageerror', (e) => state.console.push(`pageerror: ${String(e.message).slice(0, 300)}`));
  page.on('response', (r) => {
    if (r.status() < 400 || !r.url().startsWith(cfg.base)) return;
    state.http.push(`${r.request().method()} ${new URL(r.url()).pathname} -> ${r.status()}`);
  });
  return state;
}

async function settle(page) {
  await page.waitForLoadState('networkidle', { timeout: 8000 }).catch(() => {});
  await sleep(600);
}

/** O que a tela mostra, sem o menu: texto do `#conteudo` e as propriedades Inertia (só em carga completa da página). */
async function inspect(page, withProps) {
  return page.evaluate(({ withProps }) => {
    const main = document.querySelector('#conteudo') ?? document.body;
    const out = { text: main.innerText || '', component: null, serverState: null, lists: {}, scroll: document.documentElement.scrollHeight };
    if (withProps) {
      try {
        const data = JSON.parse(document.querySelector('script[data-page]').textContent);
        out.component = data.component;
        const props = data.props || {};
        out.serverState = props.serverState ?? null;
        for (const [key, value] of Object.entries(props)) {
          if (Array.isArray(value)) out.lists[key] = value.length;
          else if (value && Array.isArray(value.data)) out.lists[key] = value.data.length;
          else if (value && typeof value === 'object' && value.state && value.state !== 'ready') out.lists[key] = `estado ${value.state}`;
        }
      } catch { /* página sem Inertia */ }
    }
    return out;
  }, { withProps });
}

const lines = (text, regex) => text.split('\n').map((l) => l.trim()).filter((l) => l && regex.test(l)).map((l) => l.slice(0, 140)).slice(0, 4);

async function shoot(page, state, file, base, known = new Set()) {
  const seen = await inspect(page, base.kind === 'page');
  const record = {
    ...base, final_url: new URL(page.url()).pathname + new URL(page.url()).search, component: seen.component, server_state: seen.serverState, lists: seen.lists,
    empty_hits: lines(seen.text, EMPTY).filter((l) => !known.has(l)), warn_hits: lines(seen.text, WARN).filter((l) => !known.has(l)), console_errors: [...new Set(state.console)], http_errors: [...new Set(state.http)],
    png: `${file}.png`, chars: seen.text.length,
  };
  await page.screenshot({ path: path.join(cfg.out, `${file}.png`), type: 'png' });
  if (seen.scroll > VIEWPORT.height + 40) {
    await page.screenshot({ path: path.join(cfg.out, `${file}-full.png`), type: 'png', fullPage: true });
    record.png_full = `${file}-full.png`;
  }
  return record;
}

async function visit(page, state, screen, index, results) {
  const file = `${String(index).padStart(2, '0')}-${slug(screen.title)}`;
  state.console.length = 0;
  state.http.length = 0;
  let status = 0;
  let failure = null;
  try {
    const response = await page.goto(`${cfg.base}${screen.url}`, { waitUntil: 'domcontentloaded', timeout: 60000 });
    status = response ? response.status() : 0;
    await settle(page);
  } catch (error) {
    failure = String(error.message).split('\n')[0].slice(0, 200);
  }
  const base = { kind: 'page', title: screen.title, url: screen.url, status, failure };
  if (failure) { results.push({ ...base, final_url: screen.url, lists: {}, empty_hits: [], warn_hits: [], console_errors: state.console, http_errors: state.http, png: null }); return; }
  const first = await shoot(page, state, file, base);
  results.push(first);
  const known = new Set([...first.empty_hits, ...first.warn_hits]); // o que a página já mostrava antes da aba não conta de novo
  // Abas internas: cada uma vira um PNG próprio (a aba inicial já é o PNG da página).
  const tabs = page.locator('[role="tab"]');
  const count = await tabs.count();
  for (let i = 0; i < count; i += 1) {
    const tab = tabs.nth(i);
    if ((await tab.getAttribute('aria-selected')) === 'true') continue;
    const label = (await tab.innerText()).replace(/\s+/g, ' ').trim();
    state.console.length = 0;
    state.http.length = 0;
    try {
      await tab.click({ timeout: 10000 });
      await settle(page);
      results.push(await shoot(page, state, `${file}--aba-${slug(label)}`, { kind: 'tab', title: `${screen.title} > aba ${label}`, url: screen.url, status, failure: null }, known));
    } catch (error) {
      results.push({ kind: 'tab', title: `${screen.title} > aba ${label}`, url: screen.url, status, failure: String(error.message).split('\n')[0].slice(0, 200), lists: {}, empty_hits: [], warn_hits: [], console_errors: state.console, http_errors: state.http, png: null });
    }
  }
}

/** Ensaio do terminal remoto (v1, somente leitura): abre a sessão pela tela, observa o WebSocket e o que o terminal mostra. */
async function terminal(browser, user, password, totp) {
  const { context, page } = await login(browser, user, password, totp);
  const state = watch(page);
  const events = [];
  page.on('websocket', (ws) => {
    events.push(`abriu ${new URL(ws.url()).pathname}`);
    ws.on('framereceived', (f) => { try { events.push(`quadro recebido: ${String(JSON.parse(f.payload).type ?? 'binário')}`); } catch { events.push('quadro recebido: binário'); } });
    ws.on('close', () => events.push('WebSocket fechado'));
    ws.on('socketerror', () => events.push('WebSocket com erro'));
  });
  const t = cfg.terminal;
  const result = { asset: t.hostname, user, events, console_errors: [], http_errors: [], png: null, verdict: 'não concluído', screen_text: '' };
  try {
    await page.goto(`${cfg.base}/organizations/${t.org}/assets/${t.asset_id}?tab=terminal`, { waitUntil: 'domcontentloaded', timeout: 60000 });
    await settle(page);
    const form = page.locator('#t9-reason');
    if (!(await form.count())) {
      result.verdict = 'a tela não ofereceu o formulário (terminal indisponível para este ativo/usuário)';
    } else {
      await form.fill('Ensaio do ambiente de desenvolvimento: leitura de simulador.');
      await page.getByRole('button', { name: 'Abrir terminal' }).click();
      // Espera uma conclusão: terminal ativo, recusa/erro ou sessão encerrada (até ~50 s: o AGENT pode levar até 35 s).
      const deadline = Date.now() + 50000;
      let phase = 'conectando';
      while (Date.now() < deadline) {
        await sleep(1000);
        if (await page.locator('.t9-end').count()) { phase = 'encerrada'; break; }
        if (await page.locator('.state[role="alert"]').count()) { phase = 'erro/recusa'; break; }
        if (await page.locator('.t9-body[data-phase="active"]').count()) { phase = 'ativa'; await sleep(4000); break; }
      }
      result.verdict = `fase final: ${phase}`;
    }
  } catch (error) {
    result.verdict = `falha no ensaio: ${String(error.message).split('\n')[0].slice(0, 200)}`;
  }
  const panel = page.locator('#conteudo');
  result.screen_text = ((await panel.innerText().catch(() => '')) || '').split('\n').map((l) => l.trim()).filter(Boolean).slice(0, 60).join('\n').slice(0, 2500);
  result.console_errors = [...new Set(state.console)];
  result.http_errors = [...new Set(state.http)];
  result.png = 'terminal-ensaio.png';
  await page.screenshot({ path: path.join(cfg.out, result.png), type: 'png' });
  await context.close();
  return result;
}

const browser = await chromium.launch();
const output = { screens: [], terminal: null };
try {
  if (!cfg.terminal_only) {
    const { context, page } = await login(browser, process.env.SHOTS_LOGIN, process.env.SHOTS_PASSWORD, process.env.SHOTS_TOTP);
    const state = watch(page);
    let index = 1;
    for (const screen of cfg.screens) {
      process.stdout.write(`  ${screen.title}\n`);
      await visit(page, state, screen, index, output.screens);
      index += 1;
    }
    await context.close();
  }
  if (cfg.terminal) output.terminal = await terminal(browser, process.env.SHOTS_T_LOGIN, process.env.SHOTS_T_PASSWORD, process.env.SHOTS_T_TOTP);
} finally {
  await browser.close();
  fs.writeFileSync(path.join(cfg.out, 'results.json'), JSON.stringify(output, null, 1));
}
