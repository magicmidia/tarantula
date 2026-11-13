// Servidor local de prova (fora do repositório): serve o xterm do node_modules da WEB com a MESMA política de estilo da WEB (sem unsafe-inline).
import http from 'node:http';
import { readFileSync } from 'node:fs';
const root = process.argv[2];
const nonce = 'TESTNONCE1234567890abcdefghijklmnopqrst';
const csp = `default-src 'self'; script-src 'self' 'nonce-${nonce}'; style-src 'self' 'nonce-${nonce}'; img-src 'self' data:; font-src 'self'; connect-src 'self'; object-src 'none'; base-uri 'none'`;
const page = `<!doctype html><html><head><meta charset="utf-8"><meta property="csp-nonce" nonce="${nonce}"><link rel="stylesheet" href="/xterm.css"></head><body style="margin:0"><div id="t" style="width:900px;height:400px"></div><script type="module" src="/probe.mjs" nonce="${nonce}"></script></body></html>`;
const probe = `
import { Terminal } from '/xterm.mjs';
const nonce = document.querySelector('meta[property="csp-nonce"]').nonce;
window.__violations = [];
document.addEventListener('securitypolicyviolation', (e) => window.__violations.push(e.violatedDirective + '|' + e.effectiveDirective));
const original = document.createElement;
document.createElement = function (tag, ...rest) { const el = original.call(document, tag, ...rest); if (String(tag).toLowerCase() === 'style') el.nonce = nonce; return el; };
const term = new Terminal({ cols: 120, rows: 30, scrollback: 100 });
term.open(document.getElementById('t'));
document.createElement = original;
window.__term = term;
window.__ready = true;
`;
http.createServer((req, res) => {
  const send = (type, body) => { res.writeHead(200, { 'Content-Type': type, 'Content-Security-Policy': csp, 'Cache-Control': 'no-store' }); res.end(body); };
  if (req.url === '/') return send('text/html', page);
  if (req.url === '/probe.mjs') return send('text/javascript', probe);
  if (req.url === '/xterm.mjs') return send('text/javascript', readFileSync(`${root}/node_modules/@xterm/xterm/lib/xterm.mjs`));
  if (req.url === '/xterm.css') return send('text/css', readFileSync(`${root}/node_modules/@xterm/xterm/css/xterm.css`));
  res.writeHead(404); res.end();
}).listen(8765, '127.0.0.1', () => console.log('ok'));
