// O lado "SERVER + PTY" do terminal para o E2E do navegador (07-T17). Ferramenta de teste; não é código de produto.
// Fala o protocolo de 05-T7 no WebSocket (ticket no primeiro quadro, `opening`, `ready`, saída binária, `ack`, `resize`, `end`) com RFC 6455
// escrito à mão (sem pacote novo), e um "equipamento" de mentira que ecoa, tem um comando hostil (consultas e links) e um que acaba a sessão.
// NÃO simula regra do SERVER (grant, papel, limites): isso é provado no Rust (`tests/terminal_ws_e2e.rs`); aqui se prova o NAVEGADOR de ponta a ponta
// (xterm real, CSP, proxy reverso de mesma origem) contra um servidor que fala o protocolo.
import crypto from 'node:crypto';

const PROTOCOL = 'tarantula.terminal.v1';
const WS_PATH = '/api/v1/terminal/ws';
const GUID = '258EAFA5-E914-47DA-95CA-C5AB0DC85B11';
const ORG = 'org-e2e';
const PROMPT = '\r\nensaio-sw-01# ';
const tickets = new Map();
const sessions = new Map();

/** O que o "equipamento" e o SERVER viram: o teste confere que a única coisa recebida como entrada foi o que a pessoa digitou. */
export const log = { hellos: 0, rejected: 0, input: [], acks: 0, resize: null, closes: 0, ends: [] };

export function resetLog() {
  Object.assign(log, { hellos: 0, rejected: 0, input: [], acks: 0, resize: null, closes: 0, ends: [] });
}

const READY_ASSET = { id: 'asset-e2e' };

/** REST do terminal: `null` quando o caminho não é do terminal. */
export function terminalRest(method, path, body) {
  const base = `/api/v1/organizations/${ORG}`;
  const availability = path.match(new RegExp(`^${base}/assets/(asset-[a-z0-9-]+)/terminal-availability$`));
  if (method === 'GET' && availability) {
    const asset = availability[1];
    if (asset === 'asset-offline') return [200, { agent_online: false, read: { available: false, reason: 'agent_offline' }, telnet_available: false }];
    if (asset === 'asset-noperm') return [200, { agent_online: true, read: { available: false, reason: 'no_permission' }, telnet_available: false }];
    if (asset === 'asset-nocred') return [200, { agent_online: true, read: { available: false, reason: 'no_read_credential' }, telnet_available: false }];
    return [200, { agent_online: true, read: { available: true }, telnet_available: false }];
  }
  if (method === 'GET' && new RegExp(`^${base}/assets/asset-[a-z0-9-]+/terminal-credentials$`).test(path)) return [200, { credentials: [], revision: 1 }];
  if (method === 'POST' && new RegExp(`^${base}/assets/${READY_ASSET.id}/terminal-sessions$`).test(path)) {
    const reason = String(JSON.parse(body || '{}').reason ?? '');
    if (reason.length < 10) return [422, { code: 'invalid_request', title: 'Invalid request', status: 422 }];
    const id = crypto.randomBytes(16).toString('hex');
    const ticket = crypto.randomBytes(32).toString('hex');
    tickets.set(ticket, { id, used: false, expires: Date.now() + 60_000 });
    return [201, {
      id, state: 'pending', mode: 'read', transport: 'ssh', ticket, ticket_expires_at_unix_seconds: Math.floor(Date.now() / 1000) + 60,
      ws_path: WS_PATH, subprotocol: PROTOCOL, idle_seconds: 600, max_seconds: 14_400, recording: false,
    }];
  }
  if (method === 'POST' && new RegExp(`^${base}/terminal-sessions/[0-9a-f]{32}/close$`).test(path)) { log.closes += 1; return [200, {}]; }
  return null;
}

function frame(opcode, payload) {
  const data = Buffer.isBuffer(payload) ? payload : Buffer.from(payload);
  const head = data.length < 126 ? Buffer.from([0x80 | opcode, data.length])
    : data.length < 65_536 ? Buffer.concat([Buffer.from([0x80 | opcode, 126]), Buffer.from([data.length >> 8, data.length & 255])])
      : Buffer.concat([Buffer.from([0x80 | opcode, 127]), (() => { const b = Buffer.alloc(8); b.writeBigUInt64BE(BigInt(data.length)); return b; })()]);
  return Buffer.concat([head, data]);
}

/** Uma resposta HTTP de recusa do aperto (o SERVER real devolve Problem Details; o navegador só vê o fracasso). */
function refuse(socket, status, code) {
  const body = JSON.stringify({ code, status });
  socket.end(`HTTP/1.1 ${status} X\r\ncontent-type: application/problem+json\r\ncontent-length: ${Buffer.byteLength(body)}\r\nconnection: close\r\n\r\n${body}`);
}

// As sequências que um equipamento hostil imprime: consultas que um emulador responderia e links/título/área de transferência.
const HOSTILE = [
  '\x1b]52;c;?\x07', '\x1b]52;c;aGlzdA==\x07', '\x1b[c', '\x1b[>c', '\x1b[5n', '\x1b[6n', '\x1b[21t', '\x1b[?1000h', '\x1b[>0q',
  '\x1b]10;?\x07', '\x1b]11;?\x07', '\x1b]8;;https://evil.invalid/\x07clique aqui\x1b]8;;\x07', '\x1b]0;PWNED\x07',
].join('');

export function handleUpgrade(req, socket, publicUrl) {
  const url = new URL(req.url ?? '/', 'http://127.0.0.1');
  const key = req.headers['sec-websocket-key'];
  const protocols = String(req.headers['sec-websocket-protocol'] ?? '').split(',').map((p) => p.trim());
  if (url.pathname !== WS_PATH || typeof key !== 'string') return refuse(socket, 404, 'not_found');
  if (req.headers['sec-websocket-version'] !== '13' || !protocols.includes(PROTOCOL)) return refuse(socket, 400, 'invalid_websocket_handshake');
  // O SERVER real compara o Origin como URL com a URL pública da instalação; aqui basta a igualdade (a prova fina é do Rust).
  if (req.headers.origin !== publicUrl) { log.rejected += 1; return refuse(socket, 403, 'origin_not_allowed'); }
  const accept = crypto.createHash('sha1').update(key + GUID).digest('base64');
  socket.write(`HTTP/1.1 101 Switching Protocols\r\nUpgrade: websocket\r\nConnection: Upgrade\r\nSec-WebSocket-Accept: ${accept}\r\nSec-WebSocket-Protocol: ${PROTOCOL}\r\n\r\n`);
  serve(socket);
}

function serve(socket) {
  let buffer = Buffer.alloc(0);
  let state = 'hello';
  let line = '';
  const sendJson = (value) => socket.write(frame(1, JSON.stringify(value)));
  // Quadros de saída de no máximo 8 KiB (o SERVER real nunca passa de 16 KiB por quadro e o cliente trata mais que isso como erro de protocolo).
  const out = (text) => { const bytes = Buffer.from(text, 'utf8'); for (let at = 0; at < bytes.length; at += 8192) socket.write(frame(2, bytes.subarray(at, at + 8192))); };
  const end = (code) => { log.ends.push(code); try { sendJson({ t: 'end', code }); socket.end(frame(8, Buffer.alloc(0))); } catch { /* já fechado */ } state = 'ended'; };
  const helloTimer = setTimeout(() => { if (state === 'hello') { socket.destroy(); } }, 5000);
  socket.on('close', () => clearTimeout(helloTimer));
  socket.on('error', () => {});

  function onText(text) {
    let message;
    try { message = JSON.parse(text); } catch { return end('protocol_error'); }
    if (state === 'hello') {
      if (message.t !== 'hello' || typeof message.ticket !== 'string') return end('protocol_error');
      log.hellos += 1;
      const ticket = tickets.get(message.ticket);
      // Uso único e validade, como no SERVER real: um ticket que não vale nunca abre sessão.
      if (!ticket || ticket.used || ticket.expires < Date.now()) { return end('refused_scope'); }
      ticket.used = true;
      sessions.set(ticket.id, true);
      clearTimeout(helloTimer);
      state = 'opening';
      sendJson({ t: 'opening' });
      setTimeout(() => {
        if (state !== 'opening') return;
        state = 'ready';
        sendJson({ t: 'ready', mode: 'read', transport: 'ssh', idle_seconds: 600, max_seconds: 14_400, recording: false, window_bytes: 262_144 });
        out(`Last login: ensaio${PROMPT}`);
      }, 250);
      return;
    }
    if (message.t === 'ack') log.acks += 1;
    else if (message.t === 'resize') log.resize = { cols: message.cols, rows: message.rows };
    else if (message.t === 'close') end('user_closed');
  }

  function onBinary(data) {
    if (state !== 'ready') return;
    log.input.push(Buffer.from(data).toString('latin1'));
    for (const ch of Buffer.from(data).toString('latin1')) {
      if (ch === '\r') {
        const typed = line.trim();
        line = '';
        if (typed === 'hostile') out(`\r\n${HOSTILE}saída hostil impressa${PROMPT}`);
        else if (typed === 'expire') end('max_duration');
        else if (typed === 'burst') out(`\r\n${'0123456789abcdef'.repeat(8192)}${PROMPT}`);
        else out(`\r\n% comando de ensaio: ${typed}${PROMPT}`);
      } else {
        line += ch;
        out(ch);
      }
    }
  }

  socket.on('data', (chunk) => {
    buffer = Buffer.concat([buffer, chunk]);
    for (;;) {
      if (buffer.length < 2) return;
      const opcode = buffer[0] & 0x0f;
      const masked = (buffer[1] & 0x80) !== 0;
      let length = buffer[1] & 0x7f;
      let at = 2;
      if (length === 126) { if (buffer.length < 4) return; length = buffer.readUInt16BE(2); at = 4; }
      else if (length === 127) { if (buffer.length < 10) return; length = Number(buffer.readBigUInt64BE(2)); at = 10; }
      if (!masked) return socket.destroy();
      if (length > 16 * 1024) return socket.destroy(); // o SERVER real fecha acima de 16 KiB
      if (buffer.length < at + 4 + length) return;
      const mask = buffer.subarray(at, at + 4);
      const payload = Buffer.from(buffer.subarray(at + 4, at + 4 + length));
      for (let i = 0; i < payload.length; i += 1) payload[i] ^= mask[i % 4];
      buffer = buffer.subarray(at + 4 + length);
      if (opcode === 1) onText(payload.toString('utf8'));
      else if (opcode === 2) onBinary(payload);
      else if (opcode === 9) socket.write(frame(10, payload));
      else if (opcode === 8) { socket.end(frame(8, Buffer.alloc(0))); return; }
    }
  });
}
