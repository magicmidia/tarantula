// Ferramenta de inspeção da referência fornecida; não é código do produto.
const { chromium } = require('C:/Users/strik/.cache/codex-runtimes/codex-primary-runtime/dependencies/node/node_modules/playwright');
const fs = require('node:fs');
const path = require('node:path');
const http = require('node:http');

(async () => {
  const out = path.resolve(__dirname, '../referencias/capturas');
  fs.mkdirSync(out, { recursive: true });
  const root = path.resolve(__dirname, '../referencias/mockups');
  const server = http.createServer((req, res) => {
    let file;
    try { file = path.resolve(root, '.' + decodeURIComponent(new URL(req.url, 'http://localhost').pathname)); }
    catch { res.writeHead(400).end(); return; }
    if (!file.startsWith(root + path.sep) || !fs.existsSync(file) || !fs.statSync(file).isFile()) {
      res.writeHead(404).end(); return;
    }
    res.setHeader('Content-Type', file.endsWith('.js') ? 'application/javascript; charset=utf-8' : 'text/html; charset=utf-8');
    fs.createReadStream(file).pipe(res);
  });
  await new Promise(resolve => server.listen(0, '127.0.0.1', resolve));
  let browser;
  try {
    browser = await chromium.launch({
      executablePath: 'C:/Program Files (x86)/Microsoft/Edge/Application/msedge.exe',
      headless: true,
    });
    const page = await browser.newPage({ viewport: { width: 1440, height: 1000 } });
    const errors = [];
    page.on('pageerror', error => errors.push(error.message));
    await page.goto(`http://127.0.0.1:${server.address().port}/Tarantula%20App.dc.html`);
    await page.waitForFunction(() => document.body.innerText.includes('Visão geral'), null, { timeout: 20000 });
    await page.evaluate(() => document.fonts.ready);
    await page.screenshot({ path: path.join(out, 'dashboard-desktop.png'), fullPage: true });
    const body = await page.locator('body').innerText();
    const buttons = await page.getByRole('button').allTextContents();
    await page.setViewportSize({ width: 390, height: 844 });
    await page.waitForFunction(() => window.innerWidth === 390);
    await page.screenshot({ path: path.join(out, 'dashboard-mobile.png'), fullPage: true });
    const mobileMetrics = await page.evaluate(() => ({ viewport: innerWidth, document: document.documentElement.scrollWidth, fonts: document.fonts.status }));
    await page.screenshot({ path: path.join(out, 'dashboard-mobile-viewport.png') });
    await page.setViewportSize({ width: 1440, height: 1000 });
    await page.getByTitle('Mudar para modo escuro', { exact: true }).click();
    await page.screenshot({ path: path.join(out, 'dashboard-escuro.png'), fullPage: true });
    await page.getByTitle('Mudar para modo claro', { exact: true }).click();
    await page.getByText('Dispositivos', { exact: true }).first().click();
    await page.screenshot({ path: path.join(out, 'dispositivos-desktop.png'), fullPage: true });
    const report = { source: 'Tarantula App.dc.html', desktop: [1440, 1000], mobile: [390, 844], mobileMetrics, errors, buttons, body };
    fs.writeFileSync(path.join(out, 'inspecao.json'), JSON.stringify(report, null, 2));
    console.log(JSON.stringify({ errors, mobileMetrics, screens: ['dashboard-desktop', 'dashboard-mobile', 'dashboard-escuro', 'dispositivos-desktop'] }));
  } finally {
    if (browser) await browser.close();
    await new Promise(resolve => server.close(resolve));
  }
})().catch(error => { console.error(error.message); process.exitCode = 1; });
