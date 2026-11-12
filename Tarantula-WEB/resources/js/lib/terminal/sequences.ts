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
