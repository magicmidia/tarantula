// Ponto único entre o emulador e o canal (05-T1 T-10, 05-T9 W9-1): o que o `term.onData` entrega passa por aqui antes de ir ao SERVER.
// Segunda camada da defesa contra consultas do equipamento (a primeira é `sequences.ts`, que consome as sequências): se o emulador, por
// qualquer motivo, ainda gerar uma RESPOSTA (DA, DSR, CPR, DECRQSS, relatos de janela, mouse, foco), ela nasce como dado que começa por
// ESC e NÃO é uma tecla conhecida; aqui é descartada e contada (`terminal_reply_blocked`). Nunca chega ao equipamento.

const MOD = '[2-8]';
/** Teclas do teclado que o emulador envia começando por ESC. Tudo o mais que comece por ESC é resposta do emulador. */
const KNOWN_KEYS: RegExp[] = [
  /^\x1b$/, // Esc
  new RegExp(`^\\x1b\\[(1;${MOD})?[ABCDHF]$`), // setas, Home, End
  /^\x1bO[ABCDHF]$/, // setas e Home/End no modo de aplicação
  new RegExp(`^\\x1b\\[[1-8](;${MOD})?~$`), // Home, Insert, Delete, End, PgUp, PgDn
  /^\x1b\[Z$/, // Shift+Tab
  // F1-F4 só sem modificador: `ESC [ 1 ; n R` com modificador é também a resposta CPR (relato de posição do cursor), indistinguível.
  /^\x1bO[PQRS]$/, // F1-F4
  new RegExp(`^\\x1b\\[(1[5789]|2[0134])(;${MOD})?~$`), // F5-F12
  /^\x1b\[20[01]~$/, // marcadores de colagem
  // Alt+tecla: ESC e UM caractere que NÃO abre sequência de controle (`[` CSI, `]` OSC, `P` DCS, `O` SS3, `X`/`^`/`_` strings, `\` ST).
  /^\x1b[^\x00-\x1f\x7f[\]PO\\X^_]$/,
  /^\x1b\x7f$/, // Alt+Backspace
];

export type InputGate = {
  /** `true` quando o dado pode ir ao canal. Dado com ESC que não é tecla conhecida é descartado e contado. */
  allow(data: string): boolean;
  /** Leituras binárias (`onBinary`, mouse legado) nunca vão ao canal. */
  dropBinary(): void;
  readonly blocked: number;
};

export function createInputGate(): InputGate {
  let blocked = 0;
  return {
    allow(data: string): boolean {
      if (!data.includes('\x1b')) return true;
      if (KNOWN_KEYS.some((known) => known.test(data))) return true;
      blocked += 1;
      return false;
    },
    dropBinary(): void {
      blocked += 1;
    },
    get blocked(): number {
      return blocked;
    },
  };
}
