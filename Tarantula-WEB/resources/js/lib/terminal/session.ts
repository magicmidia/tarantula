// Cliente do WebSocket do terminal (05-T7/T9), testável sem navegador: o soquete, o relógio e os temporizadores entram por parâmetro.
// Regras de segurança desta máquina de estados (05-T1: T-02, T-12, T-14):
//  - o ticket vai SÓ no primeiro quadro (`hello`): nunca na URL nem no subprotocolo; depois de enviado o objeto o esquece;
//  - sem reconexão, sem retomada, sem reenvio: soquete fechado = sessão encerrada; o que foi digitado e não enviado é descartado;
//  - entrada só depois de `ready`; antes disso é descartada (nunca guardada para "enviar quando abrir");
//  - o `ack` só sai DEPOIS de o emulador consumir os bytes (callback de `term.write`) e nunca passa do que foi recebido: é o crédito que
//    mantém a contrapressão até o AGENT (M2); saída além da janela sem consumo é violação de protocolo (nada acumula sem limite);
//  - a espera por `ready` é de pelo menos 20 s (e 20 s depois de `opening`): o SERVER espera o AGENT até 15 s (M3).
// O PHP nunca vê este canal.

export const SUBPROTOCOL = 'tarantula.terminal.v1';
export const WS_PATH = '/api/v1/terminal/ws';
export const READY_WAIT_MS = 20_000;
/** O SERVER aceita no máximo 1 `ping` por segundo: aqui, bem acima disso. */
export const PING_EVERY_MS = 20_000;
export const ACK_BYTES = 16 * 1024;
export const ACK_EVERY_MS = 100;
/** O SERVER aceita no máximo 50 `ack` por segundo: o cliente fica em 40 (25 ms entre dois). */
export const ACK_MIN_GAP_MS = 25;
export const MAX_OUTPUT_FRAME = 16 * 1024;
/** Janela de crédito do SERVER (cada sentido): valor de referência; o que vale é o `window_bytes` do quadro `ready` (revisão do Sênior B8). */
export const WINDOW_BYTES = 256 * 1024;
/** Faixa aceita para o `window_bytes` do SERVER: fora dela o quadro é erro de protocolo (nunca um crédito sem limite). */
export const WINDOW_BYTES_MIN = 2 * MAX_OUTPUT_FRAME;
export const WINDOW_BYTES_MAX = 16 * 1024 * 1024;
export const INPUT_FRAME_MAX = 8 * 1024;
/** Limites de entrada do SERVER: 64 KiB/s sustentado e 256 KiB de rajada; o cliente fica abaixo deles para nunca ser derrubado. */
export const INPUT_RATE_PER_SECOND = 60 * 1024;
export const INPUT_BURST = 128 * 1024;
export const RESIZE_DEBOUNCE_MS = 150;
const MAX_TEXT_FRAME = 4096;

export interface SocketLike {
  binaryType: string;
  send(data: string | Uint8Array): void;
  close(code?: number): void;
  onopen: ((event: never) => void) | null;
  onmessage: ((event: MessageEvent) => void) | null;
  onclose: ((event: never) => void) | null;
  onerror: ((event: never) => void) | null;
}

export interface Clock {
  now(): number;
  setTimeout(callback: () => void, ms: number): unknown;
  clearTimeout(handle: unknown): void;
}

export type Phase = 'connecting' | 'opening' | 'ready' | 'ended';
export type Ready = { mode: 'read'; transport: 'ssh' | 'telnet'; idleSeconds: number; maxSeconds: number; recording: boolean; windowBytes: number };
export type Ending = { code: string; text: string; opened: boolean };

export interface SessionHooks {
  onPhase?(phase: Phase): void;
  onReady?(ready: Ready): void;
  onNotice?(notice: { code: string; seconds: number }): void;
  /** Saída do equipamento: o emulador escreve e chama `consumed` quando TERMINOU de processar (só então o crédito volta). */
  onOutput(bytes: Uint8Array, consumed: () => void): void;
  onEnd(ending: Ending): void;
}

export interface SessionDeps {
  url: string;
  ticket: string;
  createSocket(url: string, protocols: string[]): SocketLike;
  clock?: Clock;
}

/** Texto em português de cada encerramento (vocabulário fechado do SERVER, 05-T7, mais os do cliente); código desconhecido é o genérico. */
const END_TEXT: Record<string, string> = {
  user_closed: 'Sessão encerrada por você.',
  idle_timeout: 'Sessão encerrada por inatividade.',
  max_duration: 'Sessão encerrada: a duração máxima foi atingida.',
  grant_revoked: 'Sessão encerrada: a permissão de terminal deste dispositivo foi revogada ou venceu.',
  membership_revoked: 'Sessão encerrada: o seu vínculo com a organização foi removido.',
  user_suspended: 'Sessão encerrada: a sua conta foi suspensa.',
  organization_suspended: 'Sessão encerrada: a organização foi suspensa.',
  session_revoked: 'Sessão encerrada: a sua sessão no sistema terminou.',
  asset_unavailable: 'Sessão encerrada: o dispositivo ficou indisponível.',
  admin_terminated: 'Sessão encerrada por um administrador.',
  agent_lost: 'Sessão encerrada: o AGENT perdeu a conexão com o SERVER.',
  server_restart: 'Sessão encerrada: o SERVER foi reiniciado.',
  server_shutdown: 'Sessão encerrada: o SERVER está sendo desligado.',
  device_closed: 'O equipamento encerrou a conexão.',
  device_unreachable: 'Recusada: o AGENT não alcançou o equipamento.',
  authentication_failed: 'Recusada: o equipamento não aceitou a credencial de leitura.',
  host_key_unapproved: 'Chave de host não aprovada.',
  credential_unavailable: 'Recusada: a credencial de leitura não está disponível no AGENT.',
  login_flow_missing: 'Recusada: o modelo deste equipamento não tem fluxo de login para o terminal.',
  agent_busy: 'Recusada: o AGENT está ocupado com outras sessões.',
  time_unproven: 'Relógio do AGENT não comprovado.',
  refused_scope: 'Recusada pelo AGENT.',
  output_limit: 'Sessão encerrada: o limite de saída foi atingido.',
  input_limit: 'Sessão encerrada: o limite de entrada foi atingido.',
  slow_consumer: 'Sessão encerrada: o navegador não acompanhou a saída (consumidor lento).',
  recording_failed: 'Sessão encerrada: a gravação falhou.',
  recording_limit: 'Sessão encerrada: o limite de gravação foi atingido.',
  protocol_error: 'Sessão encerrada por erro de protocolo.',
  // Só do cliente:
  cancelled: 'Conexão cancelada.',
  connection_lost: 'A conexão com o SERVER caiu e a sessão foi encerrada. Nada foi reenviado.',
  connection_failed: 'Não foi possível conectar ao terminal.',
  open_timeout: 'O terminal não abriu a tempo.',
};

/** Encerramentos que são recusa na abertura (a faixa "Recusada" da tela); o resto é "Encerrada" ou "Erro". */
const REFUSALS = new Set(['device_unreachable', 'authentication_failed', 'host_key_unapproved', 'credential_unavailable', 'login_flow_missing', 'agent_busy', 'time_unproven', 'refused_scope']);

export function endText(code: string): string {
  return END_TEXT[code] ?? 'Sessão encerrada.';
}

export function isRefusal(code: string): boolean {
  return REFUSALS.has(code);
}

const realClock: Clock = { now: () => Date.now(), setTimeout: (cb, ms) => globalThis.setTimeout(cb, ms), clearTimeout: (h) => globalThis.clearTimeout(h as number) };

/** Pedaços de no máximo `max` bytes UTF-8, sem partir um caractere. */
export function utf8Chunks(text: string, max: number): Uint8Array[] {
  const bytes = new TextEncoder().encode(text);
  const out: Uint8Array[] = [];
  let start = 0;
  while (start < bytes.length) {
    let end = Math.min(start + max, bytes.length);
    // Recua até o começo de um caractere (byte de continuação é 10xxxxxx).
    while (end < bytes.length && end > start && (bytes[end] & 0xc0) === 0x80) end -= 1;
    out.push(bytes.slice(start, end));
    start = end;
  }
  return out;
}

export class TerminalSession {
  phase: Phase = 'connecting';
  /** Entrada descartada (antes de `ready`, depois do fim ou acima do limite): é contada, nunca guardada. */
  droppedInput = 0;
  private readonly clock: Clock;
  private readonly socket: SocketLike;
  private ticket: string | null;
  private deadline: number;
  private watchdog: unknown = null;
  private pingTimer: unknown = null;
  private ackTimer: unknown = null;
  private resizeTimer: unknown = null;
  private received = 0;
  private acked = 0;
  private lastAckAt = Number.NEGATIVE_INFINITY;
  private tokens = INPUT_BURST;
  private tokensAt: number;
  private opened = false;
  /** Crédito do SERVER; antes do `ready` vale a referência, depois o `window_bytes` que ele anunciou. */
  private windowBytes = WINDOW_BYTES;
  private lastSize: string | null = null;

  private readonly hooks: SessionHooks;

  constructor(deps: SessionDeps, hooks: SessionHooks) {
    this.hooks = hooks;
    this.clock = deps.clock ?? realClock;
    this.ticket = deps.ticket;
    this.tokensAt = this.clock.now();
    this.deadline = this.clock.now() + READY_WAIT_MS;
    this.socket = deps.createSocket(deps.url, [SUBPROTOCOL]);
    this.socket.binaryType = 'arraybuffer';
    this.socket.onopen = () => this.onOpen();
    this.socket.onmessage = (event) => this.onMessage(event.data);
    this.socket.onclose = () => this.onClose();
    this.socket.onerror = () => {};
    this.armWatchdog();
  }

  // ------------------------------------------------------------------ entrada do usuário

  /** Teclas e colagem confirmada. Antes de `ready`, depois do fim ou acima do limite: descarta (e conta). Devolve se enviou. */
  sendInput(data: string): boolean {
    if (this.phase !== 'ready' || data === '') {
      if (data !== '') this.droppedInput += 1;
      return false;
    }
    const chunks = utf8Chunks(data, INPUT_FRAME_MAX);
    const total = chunks.reduce((sum, chunk) => sum + chunk.length, 0);
    const now = this.clock.now();
    this.tokens = Math.min(INPUT_BURST, this.tokens + ((now - this.tokensAt) * INPUT_RATE_PER_SECOND) / 1000);
    this.tokensAt = now;
    if (this.tokens < total) {
      this.droppedInput += 1;
      return false;
    }
    this.tokens -= total;
    for (const chunk of chunks) this.socket.send(chunk);
    return true;
  }

  /** Tamanho do emulador: com debounce, só em `ready`, nos limites do SERVER e só quando muda. */
  resize(cols: number, rows: number): void {
    if (this.phase !== 'ready') return;
    const c = Math.min(500, Math.max(20, Math.floor(cols)));
    const r = Math.min(200, Math.max(5, Math.floor(rows)));
    this.clock.clearTimeout(this.resizeTimer);
    this.resizeTimer = this.clock.setTimeout(() => {
      this.resizeTimer = null;
      if (this.phase !== 'ready' || this.lastSize === `${c}x${r}`) return;
      this.lastSize = `${c}x${r}`;
      this.socket.send(JSON.stringify({ t: 'resize', cols: c, rows: r }));
    }, RESIZE_DEBOUNCE_MS);
  }

  /** "Encerrar" (ou "Cancelar" antes de abrir): avisa o SERVER, fecha e termina a sessão localmente. */
  close(): void {
    if (this.phase === 'ended') return;
    const wasOpen = this.opened;
    if (this.phase === 'ready' || this.phase === 'opening') this.trySend(JSON.stringify({ t: 'close' }));
    this.end(wasOpen ? 'user_closed' : 'cancelled');
  }

  // ------------------------------------------------------------------ soquete

  private onOpen(): void {
    if (this.phase === 'ended' || this.ticket === null) return;
    const ticket = this.ticket;
    this.ticket = null;
    this.socket.send(JSON.stringify({ t: 'hello', ticket }));
  }

  private onMessage(data: unknown): void {
    if (this.phase === 'ended') return;
    if (typeof data === 'string') {
      this.onText(data);
    } else if (data instanceof ArrayBuffer) {
      this.onBinary(new Uint8Array(data));
    } else {
      this.end('protocol_error');
    }
  }

  private onText(text: string): void {
    let frame: Record<string, unknown> | null = null;
    try {
      const parsed: unknown = text.length <= MAX_TEXT_FRAME ? JSON.parse(text) : null;
      frame = typeof parsed === 'object' && parsed !== null && !Array.isArray(parsed) ? (parsed as Record<string, unknown>) : null;
    } catch {
      frame = null;
    }
    const kind = frame?.t;
    if (frame === null || typeof kind !== 'string') return this.end('protocol_error');
    if (kind === 'opening' && this.phase === 'connecting') {
      this.phase = 'opening';
      // O SERVER espera o AGENT até 15 s: a partir daqui o cliente espera mais 20 s (nunca menos do que já tinha).
      this.deadline = Math.max(this.deadline, this.clock.now() + READY_WAIT_MS);
      this.armWatchdog();
      this.hooks.onPhase?.('opening');
    } else if (kind === 'ready' && (this.phase === 'connecting' || this.phase === 'opening')) {
      const ready = parseReady(frame);
      if (ready === null) return this.end('protocol_error');
      this.phase = 'ready';
      this.opened = true;
      this.windowBytes = ready.windowBytes;
      this.clock.clearTimeout(this.watchdog);
      this.watchdog = null;
      this.schedulePing();
      this.hooks.onPhase?.('ready');
      this.hooks.onReady?.(ready);
    } else if (kind === 'notice' && this.phase === 'ready') {
      if (frame.code === 'idle_warning' && typeof frame.seconds === 'number') this.hooks.onNotice?.({ code: 'idle_warning', seconds: frame.seconds });
    } else if (kind === 'end') {
      this.end(typeof frame.code === 'string' && frame.code.length <= 64 ? frame.code : 'protocol_error');
    } else {
      this.end('protocol_error');
    }
  }

  private onBinary(bytes: Uint8Array): void {
    if (this.phase !== 'ready' || bytes.length > MAX_OUTPUT_FRAME) return this.end('protocol_error');
    if (bytes.length === 0) return;
    this.received += bytes.length;
    // O SERVER nunca envia além da janela sem `ack`: o que passar do dobro é violação, não fila (W9-8).
    if (this.received - this.acked > 2 * this.windowBytes) return this.end('protocol_error');
    this.hooks.onOutput(bytes, () => this.consumed(bytes.length));
  }

  private onClose(): void {
    if (this.phase !== 'ended') this.end(this.opened ? 'connection_lost' : 'connection_failed');
  }

  // ------------------------------------------------------------------ crédito (ack)

  private pendingAck = 0;
  private pendingSince = 0;

  private consumed(length: number): void {
    if (this.phase !== 'ready') return;
    if (this.pendingAck === 0) this.pendingSince = this.clock.now();
    this.pendingAck += length;
    this.flushAck();
  }

  /** Agrupa: sai com 16 KiB pendentes ou 100 ms depois do primeiro byte pendente, e nunca com menos de 25 ms entre dois `ack` (no máximo 40/s, abaixo do limite de 50/s do SERVER). */
  private flushAck(): void {
    if (this.phase !== 'ready' || this.pendingAck === 0) return;
    this.clock.clearTimeout(this.ackTimer);
    this.ackTimer = null;
    const now = this.clock.now();
    const earliest = this.lastAckAt + ACK_MIN_GAP_MS;
    const due = this.pendingAck >= ACK_BYTES ? Math.max(now, earliest) : Math.max(this.pendingSince + ACK_EVERY_MS, earliest);
    if (due > now) {
      this.ackTimer = this.clock.setTimeout(() => this.flushAck(), due - now);
    } else {
      this.sendAck();
    }
  }

  private sendAck(): void {
    // Nunca mais do que foi recebido nem do que cabe numa janela.
    const bytes = Math.min(this.pendingAck, this.windowBytes, this.received - this.acked);
    if (bytes <= 0) return;
    this.pendingAck -= bytes;
    this.acked += bytes;
    this.lastAckAt = this.clock.now();
    this.pendingSince = this.lastAckAt;
    this.socket.send(JSON.stringify({ t: 'ack', bytes }));
    if (this.pendingAck > 0) this.flushAck();
  }

  // ------------------------------------------------------------------ relógio

  private armWatchdog(): void {
    this.clock.clearTimeout(this.watchdog);
    this.watchdog = this.clock.setTimeout(() => {
      this.watchdog = null;
      if (this.phase === 'connecting' || this.phase === 'opening') {
        if (this.clock.now() < this.deadline) this.armWatchdog();
        else this.end('open_timeout');
      }
    }, Math.max(0, this.deadline - this.clock.now()));
  }

  private schedulePing(): void {
    this.pingTimer = this.clock.setTimeout(() => {
      if (this.phase !== 'ready') return;
      this.trySend(JSON.stringify({ t: 'ping' }));
      this.schedulePing();
    }, PING_EVERY_MS);
  }

  private trySend(data: string): void {
    try {
      this.socket.send(data);
    } catch {
      // Soquete já fechado: o fim da sessão vem do `onclose`.
    }
  }

  private end(code: string): void {
    if (this.phase === 'ended') return;
    const opened = this.opened;
    this.phase = 'ended';
    this.ticket = null;
    this.pendingAck = 0;
    for (const timer of [this.watchdog, this.pingTimer, this.ackTimer, this.resizeTimer]) this.clock.clearTimeout(timer);
    this.watchdog = this.pingTimer = this.ackTimer = this.resizeTimer = null;
    this.socket.onopen = this.socket.onmessage = this.socket.onclose = this.socket.onerror = null;
    try {
      this.socket.close(1000);
    } catch {
      // Já fechado.
    }
    this.hooks.onPhase?.('ended');
    this.hooks.onEnd({ code, text: endText(code), opened });
  }
}

function parseReady(frame: Record<string, unknown>): Ready | null {
  const { mode, transport, idle_seconds: idle, max_seconds: max, recording, window_bytes: credit } = frame;
  if (mode !== 'read' || (transport !== 'ssh' && transport !== 'telnet') || typeof idle !== 'number' || typeof max !== 'number' || typeof recording !== 'boolean') return null;
  if (typeof credit !== 'number' || !Number.isInteger(credit) || credit < WINDOW_BYTES_MIN || credit > WINDOW_BYTES_MAX) return null;
  return { mode, transport, idleSeconds: idle, maxSeconds: max, recording, windowBytes: credit };
}

/** `wss://` (ou `ws://` em HTTP de desenvolvimento) da MESMA origem da página; o caminho é o do protocolo, nunca um endereço vindo do SERVER. */
export function socketUrl(page: { protocol: string; host: string }, wsPath: string): string | null {
  if (wsPath !== WS_PATH) return null;
  return `${page.protocol === 'https:' ? 'wss:' : 'ws:'}//${page.host}${WS_PATH}`;
}
