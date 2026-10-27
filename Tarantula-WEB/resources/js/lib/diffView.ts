// Apresentação do diff (03-T20): `POST /diff` do SERVER já entrega trechos (hunks), contagens, linhas voláteis ocultas e o patch;
// aqui só se arruma isso para a tela (lado a lado, unificada, destaque por trecho, navegação entre trechos). Funções puras (o teste
// Node as executa). Só sintaxe apagável (Node 24 remove os tipos). O texto vem escapado pelo SERVER e nunca vira HTML.

import type { ConfigVersion, PanelState } from './configView';

/** Resultado da comparação como a WEB o entrega à tela: pronto (`result`) ou um estado de degradação com a causa. */
export type DiffProp = {
  state: PanelState | 'ready'; side: 'left' | 'right' | null; left: ConfigVersion | null; right: ConfigVersion | null; result: TextDiff | null;
  patterns: string[]; retryAfter: number | null;
} | null;

export type DiffLine = { kind: 'context' | 'removed' | 'added'; old_line?: number; new_line?: number; text: string; no_newline?: boolean };
export type Hunk = { old_start: number; old_lines: number; new_start: number; new_lines: number; lines: DiffLine[] };
export type TextDiff = {
  representation: 'normalized' | 'sanitized'; identical: boolean; summary: { added: number; removed: number; changed: number };
  hidden: { left: number; right: number }; line_endings: { left: string; right: string }; display_escaped: boolean; hunks: Hunk[]; patch?: string;
};

/** Linha com o recorte que mudou em relação à par (`mid`), como o destaque por trecho do mockup. */
export type Marked = DiffLine & { parts: { pre: string; mid: string; post: string } | null };
export type SideRow = { left: Marked | null; right: Marked | null };

/** Prefixo e sufixo comuns de duas linhas pareadas; o meio é o que mudou. Sem meio (ou linha toda diferente) não há destaque. */
export function inlineParts(a: string, b: string): [Marked['parts'], Marked['parts']] {
  let start = 0;
  while (start < a.length && start < b.length && a[start] === b[start]) start++;
  let end = 0;
  while (end < a.length - start && end < b.length - start && a[a.length - 1 - end] === b[b.length - 1 - end]) end++;
  const split = (t: string) => ({ pre: t.slice(0, start), mid: t.slice(start, t.length - end), post: t.slice(t.length - end) });
  const left = split(a);
  const right = split(b);
  // Se não sobra contexto em comum, o destaque cobriria a linha inteira: não destacar.
  if (start === 0 && end === 0) return [null, null];
  return [left, right];
}

type Pair = { left: DiffLine | null; right: DiffLine | null; parts: [Marked['parts'], Marked['parts']] };

/** Pareia, dentro de cada bloco de mudança, a i-ésima linha removida com a i-ésima adicionada; o contexto fica ao lado de si. */
function pairs(hunk: Hunk): Pair[] {
  const rows: Pair[] = [];
  const lines = hunk.lines;
  for (let i = 0; i < lines.length;) {
    if (lines[i].kind === 'context') {
      rows.push({ left: lines[i], right: lines[i], parts: [null, null] });
      i++;
      continue;
    }
    const removed: DiffLine[] = [];
    const added: DiffLine[] = [];
    while (i < lines.length && lines[i].kind !== 'context') (lines[i].kind === 'removed' ? removed : added).push(lines[i++]);
    for (let k = 0; k < Math.max(removed.length, added.length); k++) {
      const l = removed[k] ?? null;
      const r = added[k] ?? null;
      rows.push({ left: l, right: r, parts: l && r ? inlineParts(l.text, r.text) : [null, null] });
    }
  }
  return rows;
}

export function pairHunk(hunk: Hunk): SideRow[] {
  return pairs(hunk).map((row) => ({
    left: row.left ? { ...row.left, parts: row.parts[0] } : null,
    right: row.right ? { ...row.right, parts: row.parts[1] } : null,
  }));
}

/** Linhas na ordem do patch unificado (cada bloco: remoções e depois adições), com o destaque do par. */
export function unifiedLines(hunk: Hunk): Marked[] {
  const marks = new Map<DiffLine, Marked['parts']>();
  for (const row of pairs(hunk)) {
    if (row.left && row.left.kind !== 'context') marks.set(row.left, row.parts[0]);
    if (row.right && row.right.kind !== 'context') marks.set(row.right, row.parts[1]);
  }
  return hunk.lines.map((line) => ({ ...line, parts: marks.get(line) ?? null }));
}

export function hunkTitle(h: Hunk): string {
  return `@@ -${h.old_start},${h.old_lines} +${h.new_start},${h.new_lines} @@`;
}

export function hunkLabel(h: Hunk, index: number, total: number): string {
  const changed = h.lines.filter((l) => l.kind !== 'context').length;
  return `Trecho ${index + 1} de ${total}: linhas antigas ${h.old_start} a ${h.old_start + Math.max(h.old_lines - 1, 0)}, novas ${h.new_start} a ${h.new_start + Math.max(h.new_lines - 1, 0)}, ${changed} ${changed === 1 ? 'linha alterada' : 'linhas alteradas'}`;
}

export function summaryText(s: TextDiff['summary']): string {
  return `${s.added} ${s.added === 1 ? 'adicionada' : 'adicionadas'}, ${s.removed} ${s.removed === 1 ? 'removida' : 'removidas'}, ${s.changed} ${s.changed === 1 ? 'modificada' : 'modificadas'}`;
}

export function lineCount(diff: TextDiff): number {
  return diff.hunks.reduce((total, h) => total + h.lines.length, 0);
}

/** Quantos trechos cabem em `budget` linhas desenhadas (pelo menos um); o resto aparece sob demanda. */
export function hunksWithin(hunks: Hunk[], budget: number): number {
  let used = 0;
  for (let i = 0; i < hunks.length; i++) {
    used += hunks[i].lines.length;
    if (used > budget) return Math.max(i, 1);
  }
  return hunks.length;
}

export function patchFileName(hostname: string, leftLabel: string, rightLabel: string): string {
  const part = (text: string) => text.replace(/[^A-Za-z0-9._-]+/g, '-').replace(/^-+|-+$/g, '');
  return `${part(hostname) || 'dispositivo'}_${part(leftLabel)}_${part(rightLabel)}.patch`;
}

export function lineEndingText(code: string): string {
  return ({ none: 'sem quebra de linha', lf: 'LF', crlf: 'CRLF', mixed: 'LF e CRLF misturados' } as Record<string, string>)[code] ?? code;
}
