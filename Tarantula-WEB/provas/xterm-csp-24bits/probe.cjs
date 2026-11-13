// Prova M2 (05-T9, revisão do Sênior): conta as violações de CSP (`style-src-attr`) que o xterm 6.0.0 causa com cores de paleta e de 24 bits sob a política
// da WEB (sem `unsafe-inline`). Uso, com `server.mjs` rodando (`node server.mjs <pasta da Tarantula-WEB>`): `node probe.cjs <pasta da Tarantula-WEB>`.
// Resultado de 12/11/2026 SEM o filtro; COM o filtro do produto (lib/terminal/output.ts) a inundação cai de 11.516 para 0 violações (Chromium do Playwright): texto, paleta 16 e paleta 256 = 0 violações; uma sequência de 24 bits = 1; inundação de 25 linhas x
// 100 cores distintas (fg e bg) = 11.516 violações (e console.error) em duas pinturas. Só localhost, sem rede.
const { chromium } = require(process.argv[2] + '/node_modules/@playwright/test');
(async () => {
  const browser = await chromium.launch();
  const page = await browser.newPage();
  const consoleErrors = [];
  page.on('console', (m) => { if (m.type() === 'error') consoleErrors.push(m.text().slice(0, 120)); });
  await page.goto('http://127.0.0.1:8765/');
  await page.waitForFunction(() => window.__ready === true);
  const out = await page.evaluate(async () => {
    const term = window.__term;
    const out = {};
    const write = (d) => new Promise((r) => term.write(d, r));
    const frame = () => new Promise((r) => requestAnimationFrame(() => setTimeout(r, 80)));
    const enc = new TextEncoder();
    async function measure(name, data, filtered = false) {
      window.__violations.length = 0;
      await write(filtered ? window.__filter(enc.encode(data)) : data); await frame(); await frame();
      out[name] = { violations: window.__violations.length, kinds: [...new Set(window.__violations)] };
    }
    await measure('texto simples', 'hello world\r\n');
    await measure('paleta 16 (SGR 31/42)', '\x1b[31;42mpaleta\x1b[0m\r\n');
    await measure('paleta 256 (38;5;n)', '\x1b[38;5;196mpaleta256\x1b[48;5;21m x\x1b[0m\r\n');
    await measure('24 bits, uma sequencia', '\x1b[38;2;255;10;10mrgb\x1b[0m\r\n');
    let flood = '';
    for (let row = 0; row < 25; row++) { for (let c = 0; c < 100; c++) flood += `\x1b[38;2;${(row * 10 + c) % 256};${c * 2 % 256};${row * 9 % 256}m#\x1b[48;2;${c % 256};${row % 256};9m.`; flood += '\x1b[0m\r\n'; }
    await measure('24 bits em inundacao (25 linhas x 100 cores distintas, fg e bg), SEM o filtro', flood);
    await measure('24 bits em inundacao, COM o filtro do produto (lib/terminal/output.ts)', flood, true);
    await measure('24 bits, uma sequencia, COM o filtro', '\x1b[38;2;255;10;10mrgb\x1b[0m\r\n', true);
    await measure('paleta 16/256 COM o filtro', '\x1b[31;42mA\x1b[38;5;196mB\x1b[48;5;21mC\x1b[0m\r\n', true);
    out.spansComStyleAttr = document.querySelectorAll('.xterm-rows span[style]').length;
    out.spansTotal = document.querySelectorAll('.xterm-rows span').length;
    return out;
  });
  console.log(JSON.stringify(out, null, 1));
  console.log('console.error do navegador (primeiras):', consoleErrors.length, consoleErrors.slice(0, 2));
  await browser.close();
})().catch((e) => { console.error('ERRO', e.message); process.exit(1); });
