// Filtro de bytes da SAÍDA do equipamento, antes do `term.write` (05-T9, revisão do Sênior B5/M2). Três trabalhos, todos sobre sequências CSI completas:
//  1. `CSI ? … h/l`: os modos de mouse/foco saem sem levar os outros modos junto (`stripMouseModes`);
//  2. SGR de 24 bits (`38;2;r;g;b`, `48;2;…`, `58;2;…`, também com `:`) viram a cor mais próxima da paleta de 256 (`38;5;n`): o xterm 6.0.0 pinta
//     RGB com `setAttribute('style', …)`, que a CSP sem `unsafe-inline` bloqueia (uma violação por trecho colorido: 11.516 numa tela de 2.500 cores
//     distintas). Com a paleta a cor sai por CLASSE e não há violação;
//  3. a forma de 8 bits do CSI (U+009B, `C2 9B` em UTF-8) vira `ESC [`, para os dois filtros acima a verem.
// Uma sequência partida entre dois quadros do SERVER NÃO passa sem ser vista: o filtro guarda o começo (no máximo 66 bytes: `ESC [` mais parâmetros)
// e o completa com o quadro seguinte. O que ficou guardado ao fim da sessão é descartado (nunca é escrito pela metade).
import { stripMouseModes } from './sequences.ts';

const ESC = 0x1b;
const decoder = new TextDecoder();
/** `ESC`, `[`, e até 64 bytes de parâmetros: acima disso a sequência não é uma SGR/DECSET plausível e não é retida. */
const MAX_HELD = 66;

const LEVELS = [0, 95, 135, 175, 215, 255];
const level = (v: number): number => (v < 48 ? 0 : v < 115 ? 1 : v < 155 ? 2 : v < 195 ? 3 : v < 235 ? 4 : 5);

/** A cor da paleta de 256 mais próxima de `r,g,b` (0–255): cubo 6x6x6 (16–231) ou escala de cinza (232–255). As 16 primeiras dependem do tema e não entram. */
export function nearest256(r: number, g: number, b: number): number {
  const [ri, gi, bi] = [level(r), level(g), level(b)];
  const cube = [LEVELS[ri], LEVELS[gi], LEVELS[bi]];
  const grey = Math.min(23, Math.max(0, Math.round(((r + g + b) / 3 - 8) / 10)));
  const greyValue = 8 + 10 * grey;
  const distance = (x: number, y: number, z: number) => (x - r) ** 2 + (y - g) ** 2 + (z - b) ** 2;
  return distance(greyValue, greyValue, greyValue) < distance(cube[0], cube[1], cube[2]) ? 232 + grey : 16 + 36 * ri + 6 * gi + bi;
}

const COLOR_INTRODUCERS = new Set(['38', '48', '58']);
const channel = (text: string | undefined): number | null => (text !== undefined && /^[0-9]{1,3}$/.test(text) && Number(text) <= 255 ? Number(text) : null);

/**
 * Os parâmetros de uma SGR (`31;38;2;1;2;3`) com as cores de 24 bits trocadas pela paleta de 256. Cor de 24 bits incompleta ou fora de faixa
 * (canal acima de 255, faltando canal) é DESCARTADA junto com seus parâmetros (um parâmetro solto seria lido como outro atributo); as demais ficam como
 * estão. Devolve `null` se nada sobra (a sequência inteira sai: `ESC [ m` seria o RESET, o contrário do que o equipamento pediu).
 */
export function convertSgr(params: string): string | null {
  if (params === '') return params;
  const tokens = params.split(';');
  const out: string[] = [];
  for (let i = 0; i < tokens.length; i += 1) {
    const token = tokens[i];
    const sub = token.split(':');
    if (sub.length > 1) {
      // Forma com `:`: `38:2:r:g:b`, `38:2::r:g:b` (com espaço de cor vazio) ou `38:5:n`.
      if (COLOR_INTRODUCERS.has(sub[0]) && sub[1] === '2') {
        const rgb = sub.length >= 6 ? sub.slice(3, 6) : sub.length === 5 ? sub.slice(2, 5) : [];
        const [r, g, b] = rgb.map(channel);
        if (r !== null && g !== null && b !== null && rgb.length === 3) out.push(`${sub[0]};5;${nearest256(r, g, b)}`);
      } else out.push(token);
      continue;
    }
    if (!COLOR_INTRODUCERS.has(token)) { out.push(token); continue; }
    const mode = tokens[i + 1];
    if (mode === '5') { out.push(token, '5'); if (tokens[i + 2] !== undefined) out.push(tokens[i + 2]); i += 2; continue; } // `38;5;n` passa intacta
    if (mode !== '2') { out.push(token); continue; }
    const [r, g, b] = [channel(tokens[i + 2]), channel(tokens[i + 3]), channel(tokens[i + 4])];
    if (r !== null && g !== null && b !== null) out.push(token, '5', String(nearest256(r, g, b)));
    i += Math.min(4, tokens.length - 1 - i); // os 4 seguintes (ou os que existem) saem juntos, convertidos ou descartados
  }
  return out.length === 0 ? null : out.join(';');
}

/** As SGR completas (`ESC [ … m`) de `bytes` com as cores de 24 bits convertidas; devolve o MESMO pedaço se não há o que converter. */
export function downconvertTrueColor(bytes: Uint8Array): Uint8Array {
  const parts: Uint8Array[] = [];
  let kept = 0;
  for (let at = bytes.indexOf(ESC); at !== -1; at = bytes.indexOf(ESC, at + 1)) {
    if (bytes[at + 1] !== 0x5b) continue;
    let end = at + 2;
    while (end < bytes.length && ((bytes[end] >= 0x30 && bytes[end] <= 0x39) || bytes[end] === 0x3b || bytes[end] === 0x3a)) end += 1;
    if (end >= bytes.length || bytes[end] !== 0x6d) continue; // incompleta ou não é SGR
    const text = decoder.decode(bytes.subarray(at + 2, end));
    if (!/[:]|(^|;)[345]8(;|$)/.test(text)) { at = end; continue; } // sem 38/48/58 nem `:`: nada a converter
    const converted = convertSgr(text);
    if (converted === text) { at = end; continue; }
    parts.push(bytes.subarray(kept, at));
    if (converted !== null) parts.push(new TextEncoder().encode(`\x1b[${converted}m`));
    kept = end + 1;
    at = end;
  }
  if (parts.length === 0) return bytes;
  parts.push(bytes.subarray(kept));
  const out = new Uint8Array(parts.reduce((sum, part) => sum + part.length, 0));
  let offset = 0;
  for (const part of parts) { out.set(part, offset); offset += part.length; }
  return out;
}

/** O começo de uma CSI que o quadro não terminou: `ESC` sozinho, ou `ESC [` e parâmetros (com `?`, `;`, `:`) sem a final; senão `0` (nada a reter). */
function heldLength(bytes: Uint8Array): number {
  const at = bytes.lastIndexOf(ESC);
  if (at === -1 || bytes.length - at > MAX_HELD) return 0;
  if (at === bytes.length - 1) return 1;
  if (bytes[at + 1] !== 0x5b) return 0;
  for (let i = at + 2; i < bytes.length; i += 1) if (!((bytes[i] >= 0x30 && bytes[i] <= 0x39) || bytes[i] === 0x3b || bytes[i] === 0x3a || bytes[i] === 0x3f)) return 0;
  return bytes.length - at;
}

/** `C2 9B` (CSI de 8 bits em UTF-8) vira `ESC [`: o resto do filtro só conhece a forma de 7 bits. */
function normalizeC1(bytes: Uint8Array): Uint8Array {
  if (bytes.indexOf(0x9b) === -1) return bytes;
  const out: number[] = [];
  for (let i = 0; i < bytes.length; i += 1) {
    if (bytes[i] === 0xc2 && bytes[i + 1] === 0x9b) { out.push(ESC, 0x5b); i += 1; } else out.push(bytes[i]);
  }
  return Uint8Array.from(out);
}

/**
 * O filtro com memória (uma instância por terminal): junta o começo guardado ao quadro novo, guarda o começo de uma CSI que ficou no fim e devolve o que
 * já pode ser escrito (pode ser vazio). Não bloqueia nada: só reescreve o que o emulador não pode pintar.
 */
export function createOutputFilter(): (bytes: Uint8Array) => Uint8Array {
  let held: Uint8Array = new Uint8Array(0);
  return (bytes) => {
    let data = bytes;
    if (held.length > 0) {
      data = new Uint8Array(held.length + bytes.length);
      data.set(held, 0);
      data.set(bytes, held.length);
    }
    data = normalizeC1(data);
    const keep = heldLength(data);
    held = keep > 0 ? data.slice(data.length - keep) : new Uint8Array(0);
    return downconvertTrueColor(stripMouseModes(keep > 0 ? data.subarray(0, data.length - keep) : data));
  };
}
