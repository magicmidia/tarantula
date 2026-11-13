// Visão do grafo (05-T6): zoom, pan, ajuste à tela e nível de detalhe. Funções puras (a tela só desenha). Só sintaxe apagável de tipos (roda no Node).
import type { Pos } from './layoutHierarchical.ts';

export type ViewBox = { x: number; y: number; k: number };
export const ZOOM_MIN = 0.1;
export const ZOOM_MAX = 4;
/** Acima de ~150 nós visíveis os rótulos só aparecem para seleção, passagem do mouse ou zoom maior (nível de detalhe, 1.000+ nós). */
export const LABELS_ALWAYS_UP_TO = 150;
export const LABELS_AT_ZOOM = 1.4;
/** Até este número de nós visíveis cada nó é um alvo de Tab; acima disso o teclado usa a lista (alternativa acessível). */
export const TAB_STOPS_UP_TO = 60;

export const clampZoom = (k: number): number => Math.min(ZOOM_MAX, Math.max(ZOOM_MIN, Number.isFinite(k) ? k : 1));

export function showLabels(visibleNodes: number, k: number): boolean {
  return visibleNodes <= LABELS_ALWAYS_UP_TO || k >= LABELS_AT_ZOOM;
}

/** Caixa que contém as posições (com margem), ou null se não há nó. */
export function boundsOf(positions: Iterable<Pos>, margin = 96): { minX: number; minY: number; maxX: number; maxY: number } | null {
  let box: { minX: number; minY: number; maxX: number; maxY: number } | null = null;
  for (const p of positions) {
    box = box ? { minX: Math.min(box.minX, p.x), minY: Math.min(box.minY, p.y), maxX: Math.max(box.maxX, p.x), maxY: Math.max(box.maxY, p.y) } : { minX: p.x, minY: p.y, maxX: p.x, maxY: p.y };
  }
  return box && { minX: box.minX - margin, minY: box.minY - margin, maxX: box.maxX + margin, maxY: box.maxY + margin };
}

/** "Ajustar": enquadra tudo no retângulo `width x height`; nunca amplia além de 1 (um nó só não vira gigante). */
export function fitView(positions: Iterable<Pos>, width: number, height: number): ViewBox {
  const box = boundsOf(positions);
  if (!box || width <= 0 || height <= 0) return { x: width / 2, y: height / 2, k: 1 };
  const k = clampZoom(Math.min(1, width / (box.maxX - box.minX), height / (box.maxY - box.minY)));
  return { x: width / 2 - ((box.minX + box.maxX) / 2) * k, y: height / 2 - ((box.minY + box.maxY) / 2) * k, k };
}

/** Zoom mantendo fixo o ponto (cx, cy) da tela (roda do mouse / gesto / botões). */
export function zoomAt(view: ViewBox, factor: number, cx: number, cy: number): ViewBox {
  const k = clampZoom(view.k * factor);
  const ratio = k / view.k;
  return { k, x: cx - (cx - view.x) * ratio, y: cy - (cy - view.y) * ratio };
}

export const panBy = (view: ViewBox, dx: number, dy: number): ViewBox => ({ ...view, x: view.x + dx, y: view.y + dy });

/** Largura estimada do rótulo de um nó (fonte mono de 11 px ~ 6,6 px por caractere), com teto igual ao do mockup (160 px). */
export const pillWidth = (label: string, withLabel: boolean): number => (withLabel ? Math.min(160, 40 + Math.min(label.length, 16) * 6.6) : 30);

/**
 * Quando reenquadrar a vista (revisão do Sênior B7): só no primeiro layout com nós e depois de uma ação EXPLÍCITA (`keyChanged`: outro modo,
 * site, foco, profundidade) quando o layout novo chega; NUNCA porque a atualização periódica (30 s) trouxe posições novas, o que arrancaria
 * a vista de quem está olhando um ponto do grafo. O botão "Ajustar" e a tecla 0 chamam `fit` direto e não passam por aqui.
 */
export function nextFit(wantFit: boolean, keyChanged: boolean, positionsChanged: boolean, nodeCount: number): { fit: boolean; wantFit: boolean } {
  const want = wantFit || keyChanged;
  return want && positionsChanged && nodeCount > 0 ? { fit: true, wantFit: false } : { fit: false, wantFit: want };
}

/** O primeiro de cada `id` (o grafo pode repetir um nó; duas chaves iguais no `v-for` fariam o Vue reaproveitar o elemento errado). */
export function uniqueById<T extends { id: string }>(items: readonly T[]): T[] {
  const seen = new Set<string>();
  return items.filter((item) => !seen.has(item.id) && !!seen.add(item.id));
}
