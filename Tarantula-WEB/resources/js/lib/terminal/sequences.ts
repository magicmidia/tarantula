// Sequências da SAÍDA do equipamento que o emulador não pode obedecer (05-T1 T-10, 05-T9 W9-1..4). A saída é dado hostil: pode pedir ao
// emulador que RESPONDA (a resposta vira entrada digitada no equipamento), que escreva na área de transferência, abra links, mude o título
// ou ligue o relato de mouse. Cada manipulador abaixo CONSOME a sequência (retorna `true`): o emulador não a executa e não responde.
// A lista cobre o que o `@xterm/xterm` 6.0.0 responde (conferido com o emulador sem cabeça: DA1, DA2, DSR, CPR, DECRQM, DECRQSS) e,
// por prevenção, o que versões futuras ou terminais comuns respondem (DA3, XTVERSION, XTGETTCAP, DECREQTPARM, consultas de cor, janela).
// A segunda camada é o filtro de `input.ts`.

export interface IdLike {
  prefix?: string;
  intermediates?: string;
  final: string;
}

interface Disposable {
  dispose(): void;
}

/** O que o `term.parser` do xterm expõe e esta função usa. */
export interface ParserLike {
  registerCsiHandler(id: IdLike, callback: (params: (number | number[])[]) => boolean): Disposable;
  registerOscHandler(ident: number, callback: (data: string) => boolean): Disposable;
  registerDcsHandler(id: IdLike, callback: (data: string, params: (number | number[])[]) => boolean): Disposable;
  registerEscHandler(id: IdLike, callback: () => boolean): Disposable;
}

/** CSI que o emulador responderia, por sua forma (prefixo, intermediários, final). */
export const CONSUMED_CSI: IdLike[] = [
  { final: 'c' }, { prefix: '>', final: 'c' }, { prefix: '=', final: 'c' }, // DA1, DA2, DA3
  { final: 'n' }, { prefix: '?', final: 'n' }, // DSR e CPR (inclusive os privados)
  { final: 't' }, // XTWINOPS: relato de janela, de título e de tamanho
  { final: 'x' }, // DECREQTPARM
  { intermediates: '$', final: 'p' }, { prefix: '?', intermediates: '$', final: 'p' }, // DECRQM
  { prefix: '>', final: 'q' }, // XTVERSION
  { prefix: '?', final: 'u' }, // consulta de teclado (kitty)
];

/** OSC 52 (área de transferência), 8 (links), 0/1/2 (título), 4/10/11/12 (consulta e troca de cores). */
export const CONSUMED_OSC = [0, 1, 2, 4, 8, 10, 11, 12, 52];

/** DCS que responde: DECRQSS (`$q`) e XTGETTCAP (`+q`). */
export const CONSUMED_DCS: IdLike[] = [{ intermediates: '$', final: 'q' }, { intermediates: '+', final: 'q' }];

/** Modos DECSET/DECRST de mouse (9, 1000-1006, 1015) e de relato de foco (1004): ligá-los faria o emulador enviar eventos ao equipamento. */
const MOUSE_AND_FOCUS_MODES = new Set([9, 1000, 1001, 1002, 1003, 1004, 1005, 1006, 1015, 1016]);

const ESC = 0x1b;
const encoder = new TextEncoder();

/**
 * Separa os parâmetros de mouse/foco de um `CSI ? … h/l` ANTES de o emulador ver a sequência (revisão do Sênior B5): `CSI ? 1049 ; 1000 h`
 * (tela alternativa e mouse) deixa de perder a tela alternativa por levar um modo de mouse junto. Os modos de mouse/foco saem; os demais
 * seguem na mesma sequência, na mesma posição do fluxo (sem reescrever depois). Só olha dentro de UM pedaço: uma sequência partida entre
 * dois quadros do SERVER não é reconhecida aqui e cai no manipulador de `consumeHostileSequences`, que a consome INTEIRA (lado seguro: o
 * mouse nunca liga; o outro modo da mesma sequência se perde, o que é raro e visível). A forma de 8 bits (C1) também fica com o manipulador.
 */
export function stripMouseModes(bytes: Uint8Array): Uint8Array {
  const parts: Uint8Array[] = [];
  let kept = 0; // início do trecho ainda não copiado
  for (let at = bytes.indexOf(ESC); at !== -1; at = bytes.indexOf(ESC, at + 1)) {
    if (bytes[at + 1] !== 0x5b || bytes[at + 2] !== 0x3f) continue; // ESC [ ?
    let end = at + 3;
    while (end < bytes.length && ((bytes[end] >= 0x30 && bytes[end] <= 0x39) || bytes[end] === 0x3b)) end += 1;
    const final = bytes[end];
    if (end >= bytes.length || (final !== 0x68 && final !== 0x6c)) continue; // incompleta ou outra sequência: com o manipulador
    const params = new TextDecoder().decode(bytes.subarray(at + 3, end)).split(';');
    const rest = params.filter((param) => !MOUSE_AND_FOCUS_MODES.has(Number(param)));
    if (rest.length === params.length) continue;
    parts.push(bytes.subarray(kept, at));
    if (rest.length > 0) parts.push(encoder.encode(`\x1b[?${rest.join(';')}${String.fromCharCode(final)}`));
    kept = end + 1;
    at = end;
  }
  if (parts.length === 0) return bytes;
  parts.push(bytes.subarray(kept));
  const out = new Uint8Array(parts.reduce((sum, part) => sum + part.length, 0));
  let offset = 0;
  for (const part of parts) {
    out.set(part, offset);
    offset += part.length;
  }
  return out;
}

/**
 * Registra os manipuladores. A saída continua a ser exibida normalmente: só as sequências acima deixam de ter efeito. Devolve o que
 * descarta tudo (chamado ao destruir o terminal).
 */
export function consumeHostileSequences(parser: ParserLike): () => void {
  const handles: Disposable[] = [];
  for (const id of CONSUMED_CSI) handles.push(parser.registerCsiHandler(id, () => true));
  for (const ident of CONSUMED_OSC) handles.push(parser.registerOscHandler(ident, () => true));
  for (const id of CONSUMED_DCS) handles.push(parser.registerDcsHandler(id, () => true));
  handles.push(parser.registerEscHandler({ final: 'Z' }, () => true)); // DECID
  for (const final of ['h', 'l']) {
    handles.push(parser.registerCsiHandler({ prefix: '?', final }, (params) => params.some((p) => typeof p === 'number' && MOUSE_AND_FOCUS_MODES.has(p))));
  }
  return () => handles.forEach((handle) => handle.dispose());
}
