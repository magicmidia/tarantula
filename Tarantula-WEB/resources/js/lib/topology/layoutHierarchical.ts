// Layout hierárquico da Topologia (05-T6), escrito no projeto e DETERMINÍSTICO (mesma entrada => mesmas posições; nada de Math.random).
// Raízes = nós de maior grau (desempate pelo id); camadas por busca em largura; ordenação por baricentro com teto de passadas; cada componente
// conexo ocupa a sua própria faixa; nós isolados vão para uma grade compacta. Complexidade O(passadas * (V + E log V)): 1.200 nós/2.000 enlaces
// em poucos ms. Só sintaxe apagável de tipos (roda no Node).
export type Pos = { x: number; y: number };
export type LayoutOptions = { layerGap?: number; nodeGap?: number; maxPasses?: number; wrapWidth?: number };
type Edge = { a: string; b: string };

const finite = (n: number): number => (Number.isFinite(n) ? n : 0);

export function layoutHierarchical(nodes: { id: string }[], links: Edge[], options: LayoutOptions = {}): Map<string, Pos> {
  const layerGap = options.layerGap ?? 110;
  const nodeGap = options.nodeGap ?? 96;
  const maxPasses = options.maxPasses ?? 4;
  const ids = [...new Set(nodes.map((node) => node.id))].sort();
  const known = new Set(ids);
  const adjacency = new Map<string, Set<string>>(ids.map((id) => [id, new Set<string>()]));
  for (const link of links) {
    if (link.a === link.b || !known.has(link.a) || !known.has(link.b)) continue;
    adjacency.get(link.a)?.add(link.b);
    adjacency.get(link.b)?.add(link.a);
  }
  const degree = (id: string): number => adjacency.get(id)?.size ?? 0;
  const order = [...ids].sort((x, y) => degree(y) - degree(x) || (x < y ? -1 : 1));

  // Componentes: BFS a partir do nó de maior grau ainda não visitado (a raiz do componente).
  const seen = new Set<string>();
  const components: { layers: string[][] }[] = [];
  const isolated: string[] = [];
  for (const root of order) {
    if (seen.has(root)) continue;
    seen.add(root);
    if (degree(root) === 0) { isolated.push(root); continue; }
    const layers: string[][] = [[root]];
    let frontier = [root];
    while (frontier.length > 0) {
      const next: string[] = [];
      for (const id of frontier) {
        for (const other of [...(adjacency.get(id) ?? [])].sort()) {
          if (!seen.has(other)) { seen.add(other); next.push(other); }
        }
      }
      if (next.length > 0) layers.push(next);
      frontier = next;
    }
    components.push({ layers });
  }

  // Baricentro: cada camada se ordena pela posição média dos vizinhos da camada ao lado; o teto de passadas garante o término.
  for (const component of components) {
    const { layers } = component;
    const index = new Map<string, number>();
    const reindex = (layer: string[]) => layer.forEach((id, i) => index.set(id, i));
    layers.forEach(reindex);
    const sweep = (from: number, to: number, step: number) => {
      for (let l = from; l !== to; l += step) {
        const neighbourLayer = layers[l - step];
        const inLayer = new Set(neighbourLayer);
        const score = new Map<string, number>();
        for (const id of layers[l]) {
          const positions = [...(adjacency.get(id) ?? [])].filter((other) => inLayer.has(other)).map((other) => index.get(other) ?? 0);
          score.set(id, positions.length ? positions.reduce((sum, p) => sum + p, 0) / positions.length : (index.get(id) ?? 0));
        }
        layers[l].sort((x, y) => (score.get(x) ?? 0) - (score.get(y) ?? 0) || (x < y ? -1 : 1));
        reindex(layers[l]);
      }
    };
    for (let pass = 0; pass < maxPasses; pass++) {
      sweep(1, layers.length, 1);
      sweep(layers.length - 2, -1, -1);
    }
  }

  // Cada componente vira uma caixa; as caixas se empacotam em "prateleiras" (a largura máxima evita uma linha infinita).
  type Box = { w: number; h: number; place: (dx: number, dy: number, out: Map<string, Pos>) => void };
  const boxes: Box[] = components
    .map((component) => component.layers)
    .sort((x, y) => y.flat().length - x.flat().length || (x[0][0] < y[0][0] ? -1 : 1))
    .map((layers): Box => {
      const width = Math.max(...layers.map((layer) => layer.length)) * nodeGap;
      return { w: width, h: layers.length * layerGap, place: (dx, dy, out) => layers.forEach((layer, l) => layer.forEach((id, i) => out.set(id, { x: dx + (width - layer.length * nodeGap) / 2 + i * nodeGap + nodeGap / 2, y: dy + l * layerGap + layerGap / 2 }))) };
    });
  if (isolated.length > 0) {
    const columns = Math.max(1, Math.ceil(Math.sqrt(isolated.length)));
    const rows = Math.ceil(isolated.length / columns);
    boxes.push({ w: columns * nodeGap, h: rows * layerGap, place: (dx, dy, out) => isolated.forEach((id, i) => out.set(id, { x: dx + (i % columns) * nodeGap + nodeGap / 2, y: dy + Math.floor(i / columns) * layerGap + layerGap / 2 })) });
  }
  const wrap = options.wrapWidth ?? Math.max(6 * nodeGap, Math.sqrt(ids.length) * nodeGap * 2);
  const out = new Map<string, Pos>();
  let x = 0;
  let y = 0;
  let rowHeight = 0;
  for (const box of boxes) {
    if (x > 0 && x + box.w > wrap) { x = 0; y += rowHeight + layerGap / 2; rowHeight = 0; }
    box.place(x, y, out);
    x += box.w + nodeGap;
    rowHeight = Math.max(rowHeight, box.h);
  }
  for (const [id, pos] of out) out.set(id, { x: finite(pos.x), y: finite(pos.y) });
  return out;
}
