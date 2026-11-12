// Layout "Teia" da Topologia (05-T6) com d3-force 3.0.0 (aprovada em DEC-131 #2; relatório P-01 no 05-T6): semente fixa (fonte aleatória própria, nunca
// Math.random), TETO de iterações (parada fixa, a simulação nunca "esfria sozinha para sempre") e posições iniciais por índice sobre nós ordenados
// por id. Mesma entrada + mesma semente => mesmas posições. Só sintaxe apagável de tipos (roda no Node).
import { forceCenter, forceCollide, forceLink, forceManyBody, forceSimulation } from 'd3-force';
import type { Pos } from './layoutHierarchical';

export type ForceOptions = { seed?: number; maxTicks?: number };
export const DEFAULT_SEED = 0x7a4a117a;
export const MAX_TICKS = 300;

/** Gerador congruencial linear (Numerical Recipes); a semente é inteira de 32 bits. */
export function seededRandom(seed: number): () => number {
  let state = seed >>> 0;
  return () => { state = (Math.imul(state, 1664525) + 1013904223) >>> 0; return state / 4294967296; };
}

/** Iterações para N nós: o teto cai com o tamanho (o custo por iteração cresce), mas nunca passa de MAX_TICKS nem fica abaixo de 40. */
export function ticksFor(count: number, cap: number = MAX_TICKS): number {
  return Math.max(40, Math.min(cap, Math.ceil(cap * Math.min(1, 400 / Math.max(1, count)))));
}

export function layoutForce(nodes: { id: string }[], links: { a: string; b: string }[], options: ForceOptions = {}): { positions: Map<string, Pos>; ticks: number } {
  const ids = [...new Set(nodes.map((node) => node.id))].sort();
  const known = new Set(ids);
  const sim = ids.map((id) => ({ id, x: undefined as number | undefined, y: undefined as number | undefined }));
  const edges = links.filter((l) => l.a !== l.b && known.has(l.a) && known.has(l.b)).map((l) => ({ source: l.a, target: l.b })).sort((p, q) => (p.source + p.target < q.source + q.target ? -1 : 1));
  const ticks = ticksFor(ids.length, Math.min(options.maxTicks ?? MAX_TICKS, MAX_TICKS));
  const simulation = forceSimulation(sim)
    .randomSource(seededRandom(options.seed ?? DEFAULT_SEED))
    .force('link', forceLink<{ id: string }, { source: string; target: string }>(edges).id((d) => d.id).distance(70).strength(0.6))
    .force('charge', forceManyBody().strength(-160).theta(0.9).distanceMax(500))
    .force('collide', forceCollide(22))
    .force('center', forceCenter(0, 0))
    .stop();
  for (let i = 0; i < ticks; i++) simulation.tick();
  const positions = new Map<string, Pos>();
  for (const node of sim) positions.set(node.id, { x: Number.isFinite(node.x) ? (node.x as number) : 0, y: Number.isFinite(node.y) ? (node.y as number) : 0 });
  return { positions, ticks };
}
