<script setup lang="ts">
import { computed, onBeforeUnmount, onMounted, ref, watch } from 'vue';
import { TAB_STOPS_UP_TO, fitView, nextFit, panBy, pillWidth, showLabels, uniqueById, zoomAt, type ViewBox } from '../../lib/topology/detail';
import type { Pos } from '../../lib/topology/layoutHierarchical';
import { groupByStyle, type TopoLink } from '../../lib/topology/model';

// Grafo (05-T6): SVG com zoom/pan por ponteiro, roda, botões e teclado. Posições vêm de fora (layout calculado NO CLIENTE; nunca enviadas ao SERVER).
// Os enlaces de um mesmo estilo vão num único <path> (reduz o DOM em grafos grandes); só os do nó selecionado têm alvo de clique próprio.
// Nome, porta e etiqueta são DADO de equipamento: aparecem como texto (nunca HTML) e sempre com <title>.
export type GNode = { id: string; label: string; kind: 'asset' | 'neighbor' | 'cluster'; sub?: string };
const props = defineProps<{
  nodes: GNode[]; links: TopoLink[]; positions: Map<string, Pos>; selectedNode: string | null; selectedLink: string | null; matches: Set<string>; busy?: boolean; countText: string;
  /** Muda numa ação explícita que troca o grafo (modo, site, foco, profundidade): é o único gatilho de reenquadramento além do primeiro layout. */
  fitKey?: string;
}>();
const emit = defineEmits<{ 'select-node': [id: string]; 'select-link': [id: string]; clear: [] }>();

const box = ref<HTMLElement | null>(null);
const size = ref({ w: 800, h: 520 });
const view = ref<ViewBox>({ x: 400, y: 260, k: 1 });
const labels = computed(() => showLabels(props.nodes.length, view.value.k));
const tabbable = computed(() => props.nodes.length <= TAB_STOPS_UP_TO);

// Enquadrar com o contêiner escondido (layout ainda sendo calculado) usaria o tamanho padrão: o primeiro tamanho real refaz o enquadramento.
let measured = false;
let fittedUnmeasured = false;
function fit() { fittedUnmeasured = !measured; view.value = fitView(props.positions.values(), size.value.w, size.value.h); }
let observer: ResizeObserver | null = null;
onMounted(() => {
  const el = box.value;
  if (!el) return;
  const measure = () => { measured = el.clientWidth > 0 && el.clientHeight > 0; size.value = { w: el.clientWidth || 800, h: el.clientHeight || 520 }; };
  measure();
  if (props.positions.size > 0) { fit(); wantFit = false; }
  if (typeof ResizeObserver !== 'undefined') {
    observer = new ResizeObserver(() => { const was = measured; measure(); if (!was && measured && fittedUnmeasured) fit(); });
    observer.observe(el);
  }
});
onBeforeUnmount(() => observer?.disconnect());
// Reenquadra só no primeiro layout e depois de uma ação explícita (`fitKey`); a atualização periódica (30 s) traz posições novas e NÃO mexe na
// vista (B7). Selecionar também não. "Ajustar" e a tecla 0 reenquadram quando o usuário quiser.
let wantFit = true;
watch([() => props.fitKey, () => props.positions], ([key, positions], [oldKey, oldPositions]) => {
  const next = nextFit(wantFit, key !== oldKey, positions !== oldPositions, positions.size);
  wantFit = next.wantFit;
  if (next.fit) fit();
});

const at = (id: string): Pos => props.positions.get(id) ?? { x: 0, y: 0 };
const adjacent = computed(() => {
  const set = new Set<string>();
  if (!props.selectedNode) return set;
  for (const l of props.links) {
    if (l.a.node_id === props.selectedNode) set.add(l.b.node_id);
    if (l.b.node_id === props.selectedNode) set.add(l.a.node_id);
  }
  return set;
});
const groups = computed(() => [...groupByStyle(props.links).values()].map((g) => ({
  style: g.style,
  d: g.links.filter((l) => props.positions.has(l.a.node_id) && props.positions.has(l.b.node_id)).map((l) => `M${at(l.a.node_id).x.toFixed(1)} ${at(l.a.node_id).y.toFixed(1)}L${at(l.b.node_id).x.toFixed(1)} ${at(l.b.node_id).y.toFixed(1)}`).join(''),
})));
const hot = computed(() => props.links.filter((l) => props.selectedNode !== null && (l.a.node_id === props.selectedNode || l.b.node_id === props.selectedNode) && props.positions.has(l.a.node_id) && props.positions.has(l.b.node_id)));
const placed = computed(() => uniqueById(props.nodes).filter((n) => props.positions.has(n.id)).map((n) => {
  const p = at(n.id);
  const w = pillWidth(n.label, labels.value || n.id === props.selectedNode);
  return { ...n, x: p.x, y: p.y, w, showLabel: labels.value || n.id === props.selectedNode, dim: props.selectedNode !== null && n.id !== props.selectedNode && !adjacent.value.has(n.id) };
}));

// --- pan por ponteiro (só no fundo), zoom pela roda e teclado
let drag: { x: number; y: number; id: number } | null = null;
function down(event: PointerEvent) {
  if ((event.target as Element).closest('.topo-node, .topo-hit')) return;
  drag = { x: event.clientX, y: event.clientY, id: event.pointerId };
  (event.currentTarget as Element).setPointerCapture(event.pointerId);
}
function move(event: PointerEvent) {
  if (!drag || drag.id !== event.pointerId) return;
  view.value = panBy(view.value, event.clientX - drag.x, event.clientY - drag.y);
  drag = { ...drag, x: event.clientX, y: event.clientY };
}
function up(event: PointerEvent) {
  if (drag && drag.id === event.pointerId && Math.abs(event.clientX - drag.x) < 3 && Math.abs(event.clientY - drag.y) < 3 && (event.target as Element).tagName.toLowerCase() === 'svg') emit('clear');
  drag = null;
}
function wheel(event: WheelEvent) {
  const rect = box.value?.getBoundingClientRect();
  view.value = zoomAt(view.value, event.deltaY < 0 ? 1.15 : 1 / 1.15, event.clientX - (rect?.left ?? 0), event.clientY - (rect?.top ?? 0));
}
const zoom = (factor: number) => { view.value = zoomAt(view.value, factor, size.value.w / 2, size.value.h / 2); };
function key(event: KeyboardEvent) {
  if ((event.target as Element).closest('.topo-node')) return;
  const step = 48;
  const moves: Record<string, [number, number]> = { ArrowLeft: [step, 0], ArrowRight: [-step, 0], ArrowUp: [0, step], ArrowDown: [0, -step] };
  if (moves[event.key]) { view.value = panBy(view.value, ...moves[event.key]); event.preventDefault(); }
  else if (event.key === '+' || event.key === '=') { zoom(1.2); event.preventDefault(); }
  else if (event.key === '-') { zoom(1 / 1.2); event.preventDefault(); }
  else if (event.key === '0') { fit(); event.preventDefault(); }
}
function activate(event: KeyboardEvent, id: string) { if (event.key === 'Enter' || event.key === ' ') { event.preventDefault(); emit('select-node', id); } }
defineExpose({ fit });

const ICON: Record<string, string> = { asset: 'M3 4h18v7H3zM3 13h18v7H3z', neighbor: 'M12 3a9 9 0 100 18 9 9 0 000-18zM9.5 9.5a2.5 2.5 0 114 2c-.9.6-1.5 1-1.5 2M12 17h.01', cluster: 'M12 12a3 3 0 100-6 3 3 0 000 6zM5 21a2 2 0 100-4 2 2 0 000 4zM19 21a2 2 0 100-4 2 2 0 000 4zM12 12v3M12 15l-6 3M12 15l6 3' };
const KIND_TEXT: Record<string, string> = { asset: 'equipamento gerenciado', neighbor: 'vizinho não gerenciado', cluster: 'site (agrupamento)' };
</script>

<template>
  <div ref="box" class="topo-canvas" tabindex="0" role="group" aria-label="Grafo da topologia. Setas movem a vista, mais e menos aproximam, zero ajusta à tela. Para navegar pelo teclado nó a nó, use Ver como lista."
    :aria-busy="busy" @keydown="key">
    <svg class="topo-svg" :width="size.w" :height="size.h" @pointerdown="down" @pointermove="move" @pointerup="up" @pointercancel="up" @wheel.prevent="wheel">
      <g :transform="`translate(${view.x} ${view.y}) scale(${view.k})`">
        <g fill="none" stroke-linecap="round" class="topo-links">
          <template v-for="g in groups" :key="g.style.key">
            <path v-if="g.style.double" :d="g.d" class="topo-link-conflict-outer" :stroke-width="g.style.width + 4" />
            <path :d="g.d" class="topo-link" :data-kind="g.style.kind" :stroke-width="g.style.width" :stroke-dasharray="g.style.dash || undefined" :class="{ 'topo-link-inner': g.style.double }" />
          </template>
        </g>
        <g v-if="selectedNode" fill="none" stroke-linecap="round">
          <template v-for="l in hot" :key="l.id">
            <line class="topo-link-hot" :x1="at(l.a.node_id).x" :y1="at(l.a.node_id).y" :x2="at(l.b.node_id).x" :y2="at(l.b.node_id).y" :stroke-width="l.id === selectedLink ? 4 : 3" :stroke-dasharray="l.source === 'manual' ? '10 6' : l.stale ? '1.5 5' : undefined" />
            <line class="topo-hit" :x1="at(l.a.node_id).x" :y1="at(l.a.node_id).y" :x2="at(l.b.node_id).x" :y2="at(l.b.node_id).y" stroke="transparent" stroke-width="14" @click.stop="emit('select-link', l.id)"><title>{{ l.a.port }} ↔ {{ l.b.port }}</title></line>
            <text class="topo-port o5-data" :x="at(l.a.node_id).x + (at(l.b.node_id).x - at(l.a.node_id).x) * 0.22" :y="at(l.a.node_id).y + (at(l.b.node_id).y - at(l.a.node_id).y) * 0.22" text-anchor="middle" dominant-baseline="middle">{{ l.a.port }}</text>
            <text class="topo-port o5-data" :x="at(l.a.node_id).x + (at(l.b.node_id).x - at(l.a.node_id).x) * 0.78" :y="at(l.a.node_id).y + (at(l.b.node_id).y - at(l.a.node_id).y) * 0.78" text-anchor="middle" dominant-baseline="middle">{{ l.b.port }}</text>
          </template>
        </g>
        <g v-for="n in placed" :key="n.id" class="topo-node" :class="{ 'is-selected': n.id === selectedNode, 'is-match': matches.has(n.id), 'is-dim': n.dim }" :data-kind="n.kind" :transform="`translate(${n.x} ${n.y})`"
          role="button" :tabindex="tabbable ? 0 : -1" :aria-pressed="n.id === selectedNode" :aria-label="`${n.label}${n.sub ? `, ${n.sub}` : ''}, ${KIND_TEXT[n.kind] ?? n.kind}`" @click.stop="emit('select-node', n.id)" @keydown="activate($event, n.id)">
          <title>{{ n.label }}{{ n.sub ? ` · ${n.sub}` : '' }} ({{ KIND_TEXT[n.kind] ?? n.kind }})</title>
          <rect v-if="n.id === selectedNode" class="topo-ring" :x="-n.w / 2 - 4" y="-22" :width="n.w + 8" height="44" rx="22" />
          <rect class="topo-pill" :x="-n.w / 2" y="-18" :width="n.w" height="36" rx="18" />
          <circle class="topo-icon-bg" :cx="-n.w / 2 + 18" cy="0" r="12" />
          <path class="topo-icon" :d="ICON[n.kind]" :transform="`translate(${-n.w / 2 + 11.5} -6.5) scale(.54)`" fill="none" stroke-width="2.4" stroke-linecap="round" stroke-linejoin="round" />
          <text v-if="n.showLabel" class="topo-label o5-data" :x="-n.w / 2 + 36" y="0" dominant-baseline="central">{{ n.label.length > 16 ? `${n.label.slice(0, 15)}…` : n.label }}</text>
        </g>
      </g>
    </svg>
    <div class="topo-zoom" role="group" aria-label="Zoom">
      <button type="button" class="topo-ctl" aria-label="Aproximar" title="Aproximar (+)" @click="zoom(1.2)">+</button>
      <button type="button" class="topo-ctl" aria-label="Afastar" title="Afastar (−)" @click="zoom(1 / 1.2)">−</button>
      <button type="button" class="topo-ctl topo-ctl-wide" title="Ajustar à tela (0)" @click="fit">Ajustar</button>
    </div>
    <div class="topo-count" role="status">{{ countText }}</div>
  </div>
</template>
