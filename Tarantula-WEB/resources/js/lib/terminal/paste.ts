// Colagem no terminal (05-T1 T-11, 05-T9 W9-6): o texto colado vira teclas no equipamento, então colagem com mais de uma linha só vai
// depois de a pessoa VER o texto e confirmar; caracteres de controle (exceto TAB) saem antes (uma colagem não pode levar ESC, nem um
// fim de bracketed paste forjado). Em modo leitura e em escrita. O emulador não trata o evento `paste`: o componente o intercepta.

/** Teto de uma colagem (provisório): acima disso é recusada, nunca cortada em silêncio. O SERVER aceita 64 KiB/s de entrada. */
export const PASTE_MAX_BYTES = 64 * 1024;

export type PreparedPaste = {
  /** O texto que iria ao equipamento (linhas separadas por CR, como a tecla Enter); controle removido. */
  text: string;
  /** O texto como a pessoa o confirma (linhas separadas por `\n`). */
  display: string;
  multiline: boolean;
  tooLarge: boolean;
  /** Quantos caracteres de controle foram removidos. */
  removed: number;
};

export function preparePaste(raw: string): PreparedPaste {
  const normalized = raw.replace(/\r\n|\r|\n/g, '\n');
  // C0 (menos TAB e a quebra normalizada), DEL e C1.
  const display = normalized.replace(/[\x00-\x08\x0b-\x1f\x7f-\x9f]/g, '');
  return {
    text: display.replace(/\n/g, '\r'),
    display,
    multiline: display.includes('\n'),
    tooLarge: new TextEncoder().encode(display).length > PASTE_MAX_BYTES,
    removed: normalized.length - display.length,
  };
}

/** Cadência do envio de uma colagem confirmada: um pedaço por vez, no ritmo do limite de entrada (8 KiB a cada 150 ms ≈ 55 KiB/s). */
export const PASTE_CHUNK_BYTES = 8 * 1024;
export const PASTE_GAP_MS = 150;

/** Pedaços de até `max` bytes UTF-8, sem partir um caractere. */
export function pasteChunks(text: string, max: number = PASTE_CHUNK_BYTES): string[] {
  const out: string[] = [];
  let current = '';
  let size = 0;
  for (const char of text) {
    const bytes = new TextEncoder().encode(char).length;
    if (size + bytes > max) {
      out.push(current);
      current = '';
      size = 0;
    }
    current += char;
    size += bytes;
  }
  if (current !== '') out.push(current);
  return out;
}

export interface PasteTimers {
  setTimeout(callback: () => void, ms: number): unknown;
  clearTimeout(handle: unknown): void;
}

/**
 * Envia a colagem JÁ confirmada, um pedaço por vez. `send` devolve `false` quando o canal recusou (sessão encerrada, limite de entrada):
 * o resto é descartado, nunca guardado para depois. `cancel()` descarta o que falta (a sessão acabou).
 */
export function sendPaste(text: string, send: (chunk: string) => boolean, timers: PasteTimers): { cancel(): void } {
  const chunks = pasteChunks(text);
  let next = 0;
  let timer: unknown = null;
  const step = (): void => {
    timer = null;
    if (next >= chunks.length) return;
    if (!send(chunks[next])) {
      next = chunks.length;
      return;
    }
    next += 1;
    if (next < chunks.length) timer = timers.setTimeout(step, PASTE_GAP_MS);
  };
  step();
  return { cancel: () => { next = chunks.length; timers.clearTimeout(timer); timer = null; } };
}
