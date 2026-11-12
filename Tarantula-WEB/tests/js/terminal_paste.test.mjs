// Executa com: node --test tests/js   (Node 24+ remove os tipos do .ts.)
// 05-T9 prova 3 (W9-6, T-11): colagem. Multilinha só depois de confirmar (o componente pede confirmação quando `multiline`); controle removido;
// o envio confirmado segue a cadência do limite de entrada, quadro a quadro, e para quando o canal recusa.
import assert from 'node:assert/strict';
import test from 'node:test';
import { PASTE_CHUNK_BYTES, PASTE_GAP_MS, PASTE_MAX_BYTES, pasteChunks, preparePaste, sendPaste } from '../../resources/js/lib/terminal/paste.ts';

test('linha única não pede confirmação (controle) e várias linhas pedem, com qualquer fim de linha', () => {
  assert.equal(preparePaste('show version').multiline, false);
  assert.equal(preparePaste('show version\tbrief').multiline, false);
  for (const text of ['a\nb', 'a\rb', 'a\r\nb', 'show version\n', '\nshow version']) assert.equal(preparePaste(text).multiline, true, JSON.stringify(text));
});

test('caracteres de controle saem (exceto TAB), inclusive ESC, DEL e C1; o texto de ESC forjado não vai ao equipamento', () => {
  const paste = preparePaste('ls\x1b[201~\x1b]52;c;aGk=\x07\x00\x7f\x85 -l\tok');
  assert.equal(paste.text, 'ls[201~]52;c;aGk= -l\tok');
  assert.ok(!/[\x00-\x08\x0b-\x1f\x7f-\x9f]/.test(paste.text));
  assert.ok(paste.removed >= 6);
});

test('linhas viram CR (a tecla Enter) para o equipamento e ficam \\n para a pessoa conferir', () => {
  const paste = preparePaste('a\r\nb\nc\rd');
  assert.equal(paste.display, 'a\nb\nc\nd');
  assert.equal(paste.text, 'a\rb\rc\rd');
});

test('acima de 64 KiB é recusada (nunca cortada em silêncio); no limite passa', () => {
  assert.equal(preparePaste('x'.repeat(PASTE_MAX_BYTES)).tooLarge, false);
  assert.equal(preparePaste('x'.repeat(PASTE_MAX_BYTES + 1)).tooLarge, true);
  assert.equal(preparePaste('é'.repeat(PASTE_MAX_BYTES / 2 + 1)).tooLarge, true, 'conta bytes, não caracteres');
});

test('pasteChunks respeita o máximo de bytes e não parte caractere', () => {
  const text = 'aé😀'.repeat(5000);
  const chunks = pasteChunks(text, 100);
  assert.ok(chunks.every((chunk) => new TextEncoder().encode(chunk).length <= 100));
  assert.equal(chunks.join(''), text);
});

function fakeTimers() {
  const timers = [];
  let now = 0;
  return {
    setTimeout: (fn, ms) => { const timer = { fn, at: now + ms }; timers.push(timer); return timer; },
    clearTimeout: (timer) => { const i = timers.indexOf(timer); if (i >= 0) timers.splice(i, 1); },
    advance(ms) {
      const until = now + ms;
      for (let due = timers.find((t) => t.at <= until); due; due = timers.find((t) => t.at <= until)) { timers.splice(timers.indexOf(due), 1); now = Math.max(now, due.at); due.fn(); }
      now = until;
    },
    pending: () => timers.length,
  };
}

test('o envio confirmado sai um pedaço por vez, na cadência do limite de entrada', () => {
  const timers = fakeTimers();
  const sent = [];
  const text = 'x'.repeat(PASTE_CHUNK_BYTES * 3 + 10);
  sendPaste(text, (chunk) => { sent.push(chunk.length); return true; }, timers);
  assert.deepEqual(sent, [PASTE_CHUNK_BYTES], 'só o primeiro pedaço sai de imediato');
  timers.advance(PASTE_GAP_MS - 1);
  assert.equal(sent.length, 1);
  timers.advance(1);
  assert.equal(sent.length, 2);
  timers.advance(PASTE_GAP_MS * 5);
  assert.deepEqual(sent, [PASTE_CHUNK_BYTES, PASTE_CHUNK_BYTES, PASTE_CHUNK_BYTES, 10]);
});

test('canal que recusa (sessão encerrada, limite) descarta o resto: nada fica guardado para depois; cancel também', () => {
  const timers = fakeTimers();
  const sent = [];
  sendPaste('x'.repeat(PASTE_CHUNK_BYTES * 4), (chunk) => { sent.push(chunk); return sent.length < 2; }, timers);
  timers.advance(PASTE_GAP_MS * 10);
  assert.equal(sent.length, 2, 'parou no primeiro "não"');
  assert.equal(timers.pending(), 0);
  const cancelled = fakeTimers();
  const out = [];
  const handle = sendPaste('x'.repeat(PASTE_CHUNK_BYTES * 3), (chunk) => { out.push(chunk); return true; }, cancelled);
  handle.cancel();
  cancelled.advance(PASTE_GAP_MS * 10);
  assert.equal(out.length, 1);
  assert.equal(cancelled.pending(), 0);
});
