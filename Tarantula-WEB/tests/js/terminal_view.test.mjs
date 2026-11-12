// Executa com: node --test tests/js   (Node 24+ remove os tipos do .ts.)
// 05-T9 prova 5 (estados) e W9-7: o texto de cada estado da aba (indisponível por motivo, recusa do pedido, relógio, anúncios), o nonce dos
// <style> do xterm (CSP sem unsafe-inline) e a varredura do código atrás de HTML, armazenamento do ticket e área de transferência.
import assert from 'node:assert/strict';
import { readFileSync, readdirSync } from 'node:fs';
import test from 'node:test';
import { withStyleNonce } from '../../resources/js/lib/terminal/nonce.ts';
import { clock, openFailureText, remainingAnnouncement, unavailableView } from '../../resources/js/lib/terminal/view.ts';

const ready = (over = {}) => ({ state: 'ready', data: { agentOnline: true, telnetAvailable: false, readAvailable: true, readReason: null, ...over } });

// ---------------------------------------------------------------- estados da aba

test('disponível: nenhum aviso de indisponível (a tela oferece "Abrir terminal")', () => {
  assert.equal(unavailableView(ready()), null);
});

test('cada motivo do SERVER vira o estado certo, com o texto do contrato e sem botão de abrir', () => {
  const cases = {
    agent_offline: 'O AGENT deste ativo está offline; o terminal precisa dele conectado.',
    asset_not_served: 'O AGENT deste ativo está offline; o terminal precisa dele conectado.',
    agent_outdated: 'O AGENT deste ativo precisa ser atualizado para oferecer o terminal.',
    no_read_credential: 'Não há credencial somente-leitura para este ativo.',
  };
  for (const [reason, text] of Object.entries(cases)) {
    const view = unavailableView(ready({ readAvailable: false, readReason: reason, agentOnline: reason !== 'agent_offline' }));
    assert.ok(view, reason);
    assert.equal(view.text, text, reason);
    assert.equal(view.key, reason);
  }
  for (const reason of ['no_permission', 'not_eligible', 'telnet_not_allowed', 'host_key_unapproved']) assert.ok(unavailableView(ready({ readAvailable: false, readReason: reason })), reason);
});

test('motivo desconhecido ou ausente nunca vira "disponível" nem mostra texto do SERVER', () => {
  const view = unavailableView(ready({ readAvailable: false, readReason: null, agentOnline: false }));
  assert.ok(view);
  assert.equal(view.key, 'unknown');
  assert.ok(view.text.includes('offline'));
  assert.equal(unavailableView(ready({ readAvailable: false, readReason: null }))?.text, 'O SERVER não oferece o terminal para este dispositivo agora.');
});

test('falha de leitura (SERVER fora, 403, 404) é um estado próprio, nunca "disponível"', () => {
  for (const state of ['unavailable', 'forbidden', 'not_found']) assert.ok(unavailableView({ state, data: null }), state);
  assert.ok(unavailableView({ state: 'ready', data: null }));
});

test('recusas do pedido: 503 terminal_unavailable e 409 terminal_agent_outdated viram "indisponível" com texto claro', () => {
  const off = openFailureText({ state: 'refused', status: 503, code: 'terminal_unavailable' });
  assert.equal(off.unavailable, true);
  assert.match(off.text, /ainda não oferece o terminal/);
  const old = openFailureText({ state: 'refused', status: 409, code: 'terminal_agent_outdated' });
  assert.equal(old.unavailable, true);
  assert.match(old.text, /atualizado/);
  for (const code of ['terminal_no_read_credential', 'terminal_telnet_not_allowed', 'terminal_limit_reached', 'recording_unavailable', 'asset_agent_ambiguous']) assert.equal(openFailureText({ state: 'refused', status: 409, code }).unavailable, false, code);
});

test('recusa sem código conhecido: texto por status, sem repetir texto do SERVER', () => {
  assert.match(openFailureText({ state: 'refused', status: 403, code: null }).text, /Sem permissão/);
  assert.match(openFailureText({ state: 'refused', status: 404, code: null }).text, /não foi encontrado/);
  assert.match(openFailureText({ state: 'refused', status: 429, code: null, retry_after: 7 }).text, /7 s/);
  assert.equal(openFailureText({ state: 'refused', status: 418, code: '<script>' }).text, 'O SERVER recusou o pedido. Nada foi aberto.');
  assert.equal(openFailureText({ state: 'refused', status: 400, code: 'invalid_request', errors: { reason: 'invalid_value' } }).field, 'reason');
});

test('resultado incerto nunca diz "não foi aberto": o SERVER pode ter criado a sessão', () => {
  const text = openFailureText({ state: 'uncertain' }).text;
  assert.match(text, /pode ter criado a sessão/);
  assert.ok(!/Nada foi aberto/.test(text));
});

test('relógio e anúncios: HH:MM:SS, e o aviso só ao cruzar 5 min e 1 min (nunca a cada segundo)', () => {
  assert.equal(clock(0), '00:00');
  assert.equal(clock(75), '01:15');
  assert.equal(clock(3725), '01:02:05');
  assert.equal(clock(-5), '00:00');
  assert.equal(remainingAnnouncement(301, 300), 'Restam 5 minutos para o fim da sessão.');
  assert.equal(remainingAnnouncement(61, 60), 'Resta 1 minuto para o fim da sessão.');
  assert.equal(remainingAnnouncement(500, 499), null);
  assert.equal(remainingAnnouncement(300, 299), null);
  assert.equal(remainingAnnouncement(290, 289), null);
});

// ---------------------------------------------------------------- CSP: nonce dos <style> do xterm

test('withStyleNonce põe o nonce só nos <style> criados durante a abertura e devolve createElement ao que era', () => {
  const created = [];
  const doc = { createElement(tag) { const element = { tag }; created.push(element); return element; } };
  const original = doc.createElement;
  withStyleNonce(doc, 'abc123', () => { doc.createElement('style'); doc.createElement('div'); doc.createElement('STYLE'); });
  assert.deepEqual(created.map((e) => [e.tag, e.nonce]), [['style', 'abc123'], ['div', undefined], ['STYLE', 'abc123']]);
  assert.equal(doc.createElement, original);
  doc.createElement('style');
  assert.equal(created.at(-1).nonce, undefined, 'fora da abertura nada recebe nonce');
});

test('withStyleNonce restaura createElement mesmo se a abertura lançar, e sem nonce não toca em nada', () => {
  const doc = { createElement(tag) { return { tag }; } };
  const original = doc.createElement;
  assert.throws(() => withStyleNonce(doc, 'n', () => { throw new Error('falhou'); }), /falhou/);
  assert.equal(doc.createElement, original);
  withStyleNonce(doc, undefined, () => assert.equal(doc.createElement, original));
});

// ---------------------------------------------------------------- varredura do código (W9-7, W9-9, W9-2)

const ROOT = new URL('../../resources/js/', import.meta.url);
const FILES = [
  ...readdirSync(new URL('lib/terminal/', ROOT)).map((name) => `lib/terminal/${name}`),
  'Components/Terminal.vue', 'Components/Assets/AssetTerminalTab.vue', 'Components/Assets/TerminalSessionList.vue',
];
const source = (file) => readFileSync(new URL(file, ROOT), 'utf8');
// Sem comentários: os arquivos explicam o que NÃO fazem, citando os nomes.
const code = (file) => source(file).replace(/\/\*[\s\S]*?\*\//g, '').replace(/^\s*\/\/.*$/gm, '').replace(/\s\/\/ .*$/gm, '').replace(/<!--[\s\S]*?-->/g, '');

test('o terminal nunca vira HTML: sem v-html, innerHTML, outerHTML, insertAdjacentHTML, document.write, eval ou new Function', () => {
  for (const file of FILES) assert.doesNotMatch(code(file), /v-html|innerHTML|outerHTML|insertAdjacentHTML|document\.write|\beval\(|new Function/, file);
});

test('o ticket e a saída nunca vão a armazenamento nem à área de transferência por código', () => {
  for (const file of FILES) assert.doesNotMatch(code(file), /localStorage|sessionStorage|indexedDB|document\.cookie|navigator\.clipboard|execCommand|console\./, file);
});

test('sem addon de links, clipboard, imagem, busca ou serialização; só o ajuste de tamanho', () => {
  const imports = FILES.flatMap((file) => [...code(file).matchAll(/from '(@xterm\/[^']+)'/g)].map((match) => match[1]));
  assert.deepEqual([...new Set(imports)].sort(), ['@xterm/addon-fit', '@xterm/xterm']);
  assert.match(source('Components/Terminal.vue'), /linkHandler: null/);
  assert.match(source('Components/Terminal.vue'), /windowOptions: \{\}/);
  assert.match(source('Components/Terminal.vue'), /scrollback: 5000/);
});

test('o ticket nunca aparece em template de URL: o único lugar onde sai da memória é o quadro hello', () => {
  const session = code('lib/terminal/session.ts');
  assert.equal([...session.matchAll(/ticket/g)].length > 0, true);
  assert.doesNotMatch(session, /\$\{[^}]*ticket|\+\s*ticket|url\s*[+=][^;]*ticket|protocols[^;]*ticket/);
  assert.doesNotMatch(code('Components/Assets/AssetTerminalTab.vue'), /ticket[^;\n]*(href|location|history|router|localStorage)|(href|location|history|router)[^;\n]*ticket/);
});

test('o terminal é de leitura: nenhum seletor de modo "write" nem texto de escrita na tela', () => {
  const tab = code('Components/Assets/AssetTerminalTab.vue');
  assert.doesNotMatch(tab, /mode:\s*['"]write|value="write"|Escrita/);
  assert.doesNotMatch(source('Components/Assets/AssetTerminalTab.vue'), /alterar a configuração do equipamento\. Os comandos/);
});
