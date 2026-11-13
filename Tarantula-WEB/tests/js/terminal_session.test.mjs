// Executa com: node --test tests/js   (Node 24+ remove os tipos do .ts.)
// 05-T9 prova 2 (W9-5, W9-9, W9-11, W9-12, W9-8): a máquina de estados do cliente do terminal com um WebSocket falso e um relógio falso.
// Cada teste de recusa tem o irmão que aceita no mesmo cenário (controle positivo), e nenhum depende do tempo real.
import assert from 'node:assert/strict';
import { readFileSync } from 'node:fs';
import test from 'node:test';
import {
  ACK_BYTES, endText, INPUT_BURST, INPUT_FRAME_MAX, isRefusal, MAX_OUTPUT_FRAME, PING_EVERY_MS, READY_WAIT_MS, socketUrl, SUBPROTOCOL, TerminalSession, utf8Chunks, WINDOW_BYTES,
} from '../../resources/js/lib/terminal/session.ts';

const TICKET = 'ab'.repeat(32);
const WS_URL = 'wss://tarantula.example/api/v1/terminal/ws';
const READY = { t: 'ready', mode: 'read', transport: 'ssh', idle_seconds: 600, max_seconds: 14400, recording: false, window_bytes: WINDOW_BYTES };

class FakeSocket {
  constructor(url, protocols) {
    this.url = url;
    this.protocols = protocols;
    this.sent = [];
    this.closed = false;
    this.binaryType = '';
    this.onopen = this.onmessage = this.onclose = this.onerror = null;
  }
  send(data) { if (this.closed) throw new Error('fechado'); this.sent.push(data); }
  close() { this.closed = true; }
  // lado do SERVER
  open() { this.onopen?.({}); }
  text(object) { this.onmessage?.({ data: typeof object === 'string' ? object : JSON.stringify(object) }); }
  binary(length) { this.onmessage?.({ data: new Uint8Array(length).fill(65).buffer }); }
  drop() { this.onclose?.({}); }
  frames() { return this.sent.map((frame) => (typeof frame === 'string' ? JSON.parse(frame) : { binary: frame.length })); }
  acks() { return this.frames().filter((f) => f.t === 'ack').map((f) => f.bytes); }
}

class FakeClock {
  constructor() { this.t = 0; this.timers = []; this.seq = 0; }
  now() { return this.t; }
  setTimeout(fn, ms) { const timer = { id: ++this.seq, at: this.t + ms, fn }; this.timers.push(timer); return timer.id; }
  clearTimeout(id) { this.timers = this.timers.filter((timer) => timer.id !== id); }
  advance(ms) {
    const until = this.t + ms;
    for (;;) {
      const due = this.timers.filter((timer) => timer.at <= until).sort((a, b) => a.at - b.at || a.id - b.id)[0];
      if (!due) break;
      this.timers = this.timers.filter((timer) => timer !== due);
      this.t = due.at;
      due.fn();
    }
    this.t = until;
  }
}

function start() {
  const clock = new FakeClock();
  const sockets = [];
  const events = { ends: [], phases: [], readies: [], outputs: [], notices: [] };
  const session = new TerminalSession({ url: WS_URL, ticket: TICKET, clock, createSocket: (url, protocols) => { const s = new FakeSocket(url, protocols); sockets.push(s); return s; } }, {
    onPhase: (phase) => events.phases.push(phase),
    onReady: (ready) => events.readies.push(ready),
    onNotice: (notice) => events.notices.push(notice),
    onOutput: (bytes, consumed) => events.outputs.push({ bytes, consumed }),
    onEnd: (ending) => events.ends.push(ending),
  });
  return { session, clock, sockets, socket: sockets[0], events };
}

function ready() {
  const s = start();
  s.socket.open();
  s.socket.text({ t: 'opening' });
  s.socket.text(READY);
  return s;
}

// ---------------------------------------------------------------- ticket (W9-9)

test('o hello é o PRIMEIRO quadro, leva o ticket, e o ticket não está na URL nem no subprotocolo', () => {
  const { socket, sockets } = start();
  assert.equal(sockets.length, 1);
  assert.deepEqual(socket.protocols, [SUBPROTOCOL]);
  assert.ok(!socket.url.includes(TICKET) && !socket.protocols.join(',').includes(TICKET));
  assert.deepEqual(socket.sent, [], 'nada é enviado antes de o soquete abrir');
  socket.open();
  assert.equal(socket.sent.length, 1);
  assert.deepEqual(JSON.parse(socket.sent[0]), { t: 'hello', ticket: TICKET });
  assert.equal(socket.binaryType, 'arraybuffer');
});

test('o ticket é enviado uma vez só: um segundo onopen não o reenvia', () => {
  const { socket } = start();
  socket.open();
  socket.open();
  assert.equal(socket.sent.length, 1);
});

// ---------------------------------------------------------------- entrada (W9-5)

test('entrada antes de ready é descartada e NÃO é enviada depois (nem reenviada ao abrir)', () => {
  const { session, socket, events } = start();
  socket.open();
  assert.equal(session.sendInput('ls\r'), false);
  socket.text({ t: 'opening' });
  assert.equal(session.sendInput('show version\r'), false);
  socket.text(READY);
  assert.deepEqual(socket.frames().map((f) => f.t ?? 'bin'), ['hello'], 'só o hello saiu: nada digitado antes de ready foi guardado');
  assert.equal(session.droppedInput, 2);
  assert.equal(events.readies.length, 1);
});

test('controle positivo: depois de ready a entrada vai como quadro binário', () => {
  const { session, socket } = ready();
  assert.equal(session.sendInput('show version\r'), true);
  const last = socket.sent.at(-1);
  assert.ok(last instanceof Uint8Array);
  assert.equal(new TextDecoder().decode(last), 'show version\r');
});

test('queda do WebSocket: nenhuma reconexão, nenhum reenvio, entrada seguinte descartada (T-14)', () => {
  const { session, socket, sockets, events, clock } = ready();
  session.sendInput('a');
  const sentBefore = socket.sent.length;
  socket.drop();
  clock.advance(120_000);
  assert.equal(sockets.length, 1, 'não abriu um segundo soquete');
  assert.equal(events.ends.length, 1);
  assert.equal(events.ends[0].code, 'connection_lost');
  assert.equal(events.ends[0].opened, true);
  assert.equal(session.sendInput('b'), false);
  assert.equal(socket.sent.length, sentBefore, 'nada mais foi enviado');
  assert.equal(session.phase, 'ended');
});

test('queda antes de abrir é falha de conexão (e também não reconecta)', () => {
  const { socket, sockets, events, clock } = start();
  socket.drop();
  clock.advance(120_000);
  assert.equal(sockets.length, 1);
  assert.deepEqual(events.ends.map((e) => [e.code, e.opened]), [['connection_failed', false]]);
});

test('o tamanho da entrada: quadros de no máximo 8 KiB sem partir caractere, e acima da rajada é descartado', () => {
  const { session, socket } = ready();
  assert.equal(session.sendInput('é'.repeat(10000)), true); // 20000 bytes
  const frames = socket.sent.filter((f) => f instanceof Uint8Array);
  assert.ok(frames.length >= 3 && frames.every((f) => f.length <= INPUT_FRAME_MAX));
  assert.equal(new TextDecoder().decode(Buffer.concat(frames)), 'é'.repeat(10000));
  const before = socket.sent.length;
  assert.equal(session.sendInput('x'.repeat(INPUT_BURST)), false, 'a rajada já foi gasta');
  assert.equal(socket.sent.length, before);
});

test('o crédito de entrada volta com o tempo (controle do limite)', () => {
  const { session, clock } = ready();
  assert.equal(session.sendInput('x'.repeat(INPUT_BURST - 1000)), true);
  assert.equal(session.sendInput('x'.repeat(50_000)), false);
  clock.advance(1000);
  assert.equal(session.sendInput('x'.repeat(50_000)), true);
});

test('utf8Chunks não parte um caractere e respeita o máximo', () => {
  const chunks = utf8Chunks('aé😀'.repeat(100), 7);
  assert.ok(chunks.every((chunk) => chunk.length <= 7));
  assert.equal(new TextDecoder().decode(Buffer.concat(chunks)), 'aé😀'.repeat(100));
});

// ---------------------------------------------------------------- vocabulário de encerramento

const CLOSE_REASONS = (() => {
  const yaml = readFileSync(new URL('../../../Tarantula-SERVER/protocol/admin.openapi.yaml', import.meta.url), 'utf8');
  const match = /close_reason:\s*\n\s*type: \[string, 'null'\]\s*\n\s*enum: \[([^\]]+)\]/.exec(yaml);
  assert.ok(match, 'lista de close_reason não encontrada na OpenAPI');
  return match[1].split(',').map((item) => item.trim()).filter((item) => item !== 'null');
})();

test('end com cada código fechado do SERVER mostra o texto próprio (nunca o genérico) e a OpenAPI não ganhou código sem texto', () => {
  assert.ok(CLOSE_REASONS.length >= 28);
  for (const code of CLOSE_REASONS) {
    const { socket, events } = ready();
    socket.text({ t: 'end', code });
    assert.equal(events.ends.length, 1, code);
    assert.equal(events.ends[0].code, code);
    assert.equal(events.ends[0].text, endText(code));
    assert.notEqual(events.ends[0].text, 'Sessão encerrada.', `${code} sem texto próprio`);
    assert.equal(events.ends[0].opened, true);
  }
});

test('código desconhecido ou fora de forma vira o texto genérico (nunca texto livre do SERVER)', () => {
  const unknown = start();
  unknown.socket.open();
  unknown.socket.text({ t: 'end', code: 'texto_novo_do_servidor' });
  assert.equal(unknown.events.ends[0].text, 'Sessão encerrada.');
  const evil = start();
  evil.socket.text({ t: 'end', code: '<img src=x onerror=alert(1)>'.repeat(10) });
  assert.equal(evil.events.ends[0].code, 'protocol_error');
  assert.ok(!evil.events.ends[0].text.includes('<'));
});

test('recusa na abertura (assinatura/escopo, chave de host, relógio) é distinguida de encerramento', () => {
  for (const code of ['refused_scope', 'host_key_unapproved', 'time_unproven', 'authentication_failed', 'device_unreachable', 'agent_busy']) assert.equal(isRefusal(code), true, code);
  for (const code of ['user_closed', 'idle_timeout', 'max_duration', 'agent_lost', 'slow_consumer']) assert.equal(isRefusal(code), false, code);
  const { socket, events } = start();
  socket.open();
  socket.text({ t: 'opening' });
  socket.text({ t: 'end', code: 'host_key_unapproved' });
  assert.deepEqual(events.ends.map((e) => [e.code, e.opened]), [['host_key_unapproved', false]]);
  assert.equal(events.ends[0].text, 'Chave de host não aprovada.');
});

// ---------------------------------------------------------------- espera por ready (M3, W9-12)

test('ready nunca chega: aos 19 s ainda espera; aos 20 s desiste (e só então)', () => {
  const { socket, clock, events, session } = start();
  socket.open();
  clock.advance(READY_WAIT_MS - 1000);
  assert.equal(events.ends.length, 0, 'aos 19 s ainda espera');
  assert.equal(session.phase, 'connecting');
  clock.advance(1000);
  assert.deepEqual(events.ends.map((e) => e.code), ['open_timeout']);
  assert.equal(socket.closed, true);
});

test('com opening aos 14 s a espera vai até 34 s (20 s a partir do opening); ready aos 33 s ainda vale', () => {
  const a = start();
  a.socket.open();
  a.clock.advance(14_000);
  a.socket.text({ t: 'opening' });
  a.clock.advance(19_900);
  assert.equal(a.events.ends.length, 0, 'aos 33,9 s ainda espera');
  a.clock.advance(100);
  assert.deepEqual(a.events.ends.map((e) => e.code), ['open_timeout']);
  const b = start();
  b.socket.open();
  b.clock.advance(14_000);
  b.socket.text({ t: 'opening' });
  b.clock.advance(19_000);
  b.socket.text(READY);
  b.clock.advance(60_000);
  assert.equal(b.events.ends.length, 0, 'controle: ready dentro do prazo abre a sessão');
  assert.equal(b.session.phase, 'ready');
});

test('opening cedo não encurta a espera: continua valendo o prazo original de 20 s do início', () => {
  const { socket, clock, events } = start();
  socket.open();
  clock.advance(1000);
  socket.text({ t: 'opening' }); // prazo = max(20 s, 1 s + 20 s) = 21 s
  clock.advance(19_900);
  assert.equal(events.ends.length, 0);
  clock.advance(200);
  assert.equal(events.ends.length, 1);
});

// ---------------------------------------------------------------- ack (M2, W9-11, W9-8)

test('o ack só sai DEPOIS do callback de consumo, e nunca antes (crédito não inflado)', () => {
  const { socket, clock, events } = ready();
  socket.binary(MAX_OUTPUT_FRAME);
  clock.advance(5000);
  assert.deepEqual(socket.acks(), [], 'recebido e ainda não consumido pelo emulador: nada de ack');
  events.outputs[0].consumed();
  assert.deepEqual(socket.acks(), [MAX_OUTPUT_FRAME], '16 KiB consumidos saem na hora');
});

test('abaixo de 16 KiB o ack é agrupado e sai 100 ms depois do primeiro byte consumido', () => {
  const { socket, clock, events } = ready();
  socket.binary(1000);
  socket.binary(2000);
  events.outputs[0].consumed();
  clock.advance(99);
  assert.deepEqual(socket.acks(), []);
  events.outputs[1].consumed();
  clock.advance(1);
  assert.deepEqual(socket.acks(), [3000]);
});

test('o ack nunca passa do recebido, e consumo duplicado depois do fim não manda nada', () => {
  const { socket, clock, events, session } = ready();
  for (let i = 0; i < 40; i += 1) socket.binary(1500);
  for (const { consumed } of events.outputs) consumed();
  clock.advance(1000);
  const total = socket.acks().reduce((sum, n) => sum + n, 0);
  assert.equal(total, 40 * 1500);
  assert.ok(socket.acks().every((n) => n >= 1 && n <= WINDOW_BYTES));
  socket.text({ t: 'end', code: 'user_closed' });
  const frames = socket.sent.length;
  events.outputs[0].consumed();
  clock.advance(1000);
  assert.equal(socket.sent.length, frames);
  assert.equal(session.phase, 'ended');
});

test('no máximo 50 ack por segundo, mesmo com o emulador consumindo tudo na hora (o SERVER só envia enquanto há crédito)', () => {
  const { socket, clock, events } = ready();
  let sent = 0;
  for (let ms = 0; ms < 1000; ms += 2) {
    const unacked = sent - socket.acks().reduce((sum, n) => sum + n, 0);
    if (unacked + MAX_OUTPUT_FRAME <= WINDOW_BYTES) {
      socket.binary(MAX_OUTPUT_FRAME);
      sent += MAX_OUTPUT_FRAME;
      events.outputs.at(-1).consumed();
    }
    clock.advance(2);
  }
  const acks = socket.acks();
  assert.ok(acks.length >= 10, 'o crédito volta enquanto há saída');
  assert.ok(acks.length <= 50, `ack demais em 1 s: ${acks.length}`);
  assert.ok(acks.every((n) => n >= 1 && n <= WINDOW_BYTES));
  assert.ok(acks.reduce((sum, n) => sum + n, 0) <= sent);
});

test('saída além do dobro da janela sem consumo é violação de protocolo (nada acumula sem limite)', () => {
  const { socket, events } = ready();
  const frames = (2 * WINDOW_BYTES) / MAX_OUTPUT_FRAME;
  for (let i = 0; i < frames; i += 1) socket.binary(MAX_OUTPUT_FRAME);
  assert.equal(events.ends.length, 0, 'exatamente o dobro ainda cabe');
  socket.binary(1);
  assert.deepEqual(events.ends.map((e) => e.code), ['protocol_error']);
});

test('controle: o mesmo volume com consumo em dia nunca é violação', () => {
  const { socket, events, clock } = ready();
  for (let i = 0; i < 200; i += 1) {
    socket.binary(MAX_OUTPUT_FRAME);
    events.outputs.at(-1).consumed();
    clock.advance(50);
  }
  assert.equal(events.ends.length, 0);
});

test('quadro de saída acima de 16 KiB, ou binário antes de ready, é protocol_error', () => {
  const big = ready();
  big.socket.binary(MAX_OUTPUT_FRAME + 1);
  assert.equal(big.events.ends[0].code, 'protocol_error');
  const early = start();
  early.socket.open();
  early.socket.binary(10);
  assert.equal(early.events.ends[0].code, 'protocol_error');
  assert.equal(early.events.outputs.length, 0);
});

// ---------------------------------------------------------------- ping, resize, fechamento

test('ping só depois de ready e bem espaçado (o SERVER aceita 1 por segundo)', () => {
  const { socket, clock } = start();
  socket.open();
  clock.advance(10_000);
  socket.text(READY);
  clock.advance(5 * PING_EVERY_MS + 100);
  const pings = socket.frames().filter((f) => f.t === 'ping');
  assert.equal(pings.length, 5);
  assert.ok(PING_EVERY_MS >= 10_000, 'bem acima de 1 s');
});

test('resize: debounce, limites do SERVER, só em ready e só quando muda', () => {
  const { session, socket, clock } = start();
  socket.open();
  session.resize(100, 30);
  clock.advance(1000);
  assert.deepEqual(socket.frames().filter((f) => f.t === 'resize'), [], 'antes de ready não há resize');
  socket.text(READY);
  session.resize(100, 30);
  session.resize(101, 31);
  session.resize(120, 40);
  clock.advance(149);
  assert.deepEqual(socket.frames().filter((f) => f.t === 'resize'), []);
  clock.advance(1);
  assert.deepEqual(socket.frames().filter((f) => f.t === 'resize'), [{ t: 'resize', cols: 120, rows: 40 }]);
  session.resize(120, 40);
  clock.advance(500);
  assert.equal(socket.frames().filter((f) => f.t === 'resize').length, 1, 'mesmo tamanho não reenvia');
  session.resize(5, 1000);
  clock.advance(500);
  assert.deepEqual(socket.frames().filter((f) => f.t === 'resize').at(-1), { t: 'resize', cols: 20, rows: 200 });
});

test('fechamento limpo: avisa o SERVER, fecha o soquete, termina uma vez e ignora o que vier depois', () => {
  const { session, socket, events } = ready();
  session.close();
  assert.deepEqual(socket.frames().at(-1), { t: 'close' });
  assert.equal(socket.closed, true);
  assert.deepEqual(events.ends.map((e) => [e.code, e.opened]), [['user_closed', true]]);
  session.close();
  socket.text({ t: 'end', code: 'idle_timeout' });
  socket.binary(10);
  assert.equal(events.ends.length, 1);
  assert.equal(session.sendInput('x'), false);
});

test('cancelar antes de abrir não envia quadro de close (o ticket nunca foi usado)', () => {
  const { session, socket, events } = start();
  session.close();
  assert.deepEqual(socket.sent, []);
  assert.deepEqual(events.ends.map((e) => [e.code, e.opened]), [['cancelled', false]]);
});

// ---------------------------------------------------------------- forma dos quadros

test('quadro de texto fora do esquema, JSON inválido ou tipo desconhecido encerra por protocol_error', () => {
  for (const bad of ['não é json', '[1,2]', '{"t":"surpresa"}', '{"sem":"t"}', '{"t":"ready","mode":"write","transport":"ssh","idle_seconds":1,"max_seconds":1,"recording":false}', '{"t":"ready","mode":"read","transport":"ssh"}', `{"t":"opening","x":"${'a'.repeat(5000)}"}`]) {
    const { socket, events } = start();
    socket.open();
    socket.text(bad);
    assert.deepEqual(events.ends.map((e) => e.code), ['protocol_error'], bad.slice(0, 40));
  }
});

test('um segundo ready, ou opening depois de ready, é violação (controle: o primeiro é aceito)', () => {
  const { socket, events } = ready();
  assert.equal(events.readies.length, 1);
  socket.text({ t: 'opening' });
  assert.deepEqual(events.ends.map((e) => e.code), ['protocol_error']);
  const again = ready();
  again.socket.text(READY);
  assert.deepEqual(again.events.ends.map((e) => e.code), ['protocol_error']);
});

test('o aviso de inatividade chega como notice e só em ready', () => {
  const { socket, events } = ready();
  socket.text({ t: 'notice', code: 'idle_warning', seconds: 60 });
  assert.deepEqual(events.notices, [{ code: 'idle_warning', seconds: 60 }]);
});

// ---------------------------------------------------------------- fluxo completo (controle positivo)

test('fluxo completo: hello, opening, ready, saída com ack, entrada, ping, fim do SERVER', () => {
  const { session, socket, clock, events } = start();
  socket.open();
  socket.text({ t: 'opening' });
  clock.advance(300);
  socket.text(READY);
  assert.deepEqual(events.phases, ['opening', 'ready']);
  assert.deepEqual(events.readies, [{ mode: 'read', transport: 'ssh', idleSeconds: 600, maxSeconds: 14400, recording: false, windowBytes: WINDOW_BYTES }]);
  socket.binary(ACK_BYTES);
  events.outputs[0].consumed();
  assert.equal(session.sendInput('show clock\r'), true);
  clock.advance(PING_EVERY_MS);
  socket.text({ t: 'end', code: 'idle_timeout' });
  assert.deepEqual(socket.frames().map((f) => f.t ?? 'entrada'), ['hello', 'ack', 'entrada', 'ping']);
  assert.deepEqual(events.ends.map((e) => [e.code, e.opened]), [['idle_timeout', true]]);
  assert.deepEqual(events.phases, ['opening', 'ready', 'ended']);
});

// ---------------------------------------------------------------- URL

test('socketUrl: mesma origem da página, wss em https, e só o caminho do protocolo', () => {
  assert.equal(socketUrl({ protocol: 'https:', host: 'tarantula.example' }, '/api/v1/terminal/ws'), 'wss://tarantula.example/api/v1/terminal/ws');
  assert.equal(socketUrl({ protocol: 'http:', host: 'localhost:8000' }, '/api/v1/terminal/ws'), 'ws://localhost:8000/api/v1/terminal/ws');
  assert.equal(socketUrl({ protocol: 'https:', host: 'tarantula.example' }, '//evil.example/x'), null);
  assert.equal(socketUrl({ protocol: 'https:', host: 'tarantula.example' }, 'wss://evil.example/api/v1/terminal/ws'), null);
});

// ---------------------------------------------------------------- janela do `ready` (revisão do Sênior B8)

function readyWith(windowBytes) {
  const s = start();
  s.socket.open();
  s.socket.text({ t: 'opening' });
  s.socket.text({ ...READY, window_bytes: windowBytes });
  return s;
}

test('a janela é a do `ready`, não a constante: 64 KiB anunciados ⇒ o dobro (128 KiB) cabe e 1 byte a mais é violação', () => {
  const small = 64 * 1024;
  const { socket, events, session } = readyWith(small);
  assert.equal(events.readies[0].windowBytes, small);
  for (let i = 0; i < (2 * small) / MAX_OUTPUT_FRAME; i += 1) socket.binary(MAX_OUTPUT_FRAME);
  assert.equal(events.ends.length, 0, 'exatamente o dobro da janela anunciada ainda cabe');
  socket.binary(1);
  assert.deepEqual(events.ends.map((e) => e.code), ['protocol_error']);
  assert.equal(session.phase, 'ended');
});

test('controle: com uma janela maior (1 MiB) o mesmo volume de 512 KiB sem consumo NÃO é violação', () => {
  const { socket, events } = readyWith(1024 * 1024);
  for (let i = 0; i < (512 * 1024) / MAX_OUTPUT_FRAME; i += 1) socket.binary(MAX_OUTPUT_FRAME);
  assert.equal(events.ends.length, 0);
});

test('um ack nunca passa da janela anunciada', () => {
  const small = 32 * 1024;
  const { socket, events, clock } = readyWith(small);
  for (let i = 0; i < 4; i += 1) {
    socket.binary(MAX_OUTPUT_FRAME);
    events.outputs.at(-1).consumed();
  }
  clock.advance(1000);
  assert.ok(socket.acks().length > 0);
  assert.ok(socket.acks().every((n) => n <= small));
});

test('`ready` sem janela válida (ausente, texto, zero, fracionária, acima de 16 MiB) é erro de protocolo', () => {
  for (const bad of [undefined, '262144', 0, 1000.5, 17 * 1024 * 1024, -1]) {
    const s = start();
    s.socket.open();
    s.socket.text({ ...READY, window_bytes: bad });
    assert.deepEqual(s.events.ends.map((e) => e.code), ['protocol_error'], String(bad));
    assert.equal(s.events.readies.length, 0);
  }
});
