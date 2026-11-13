<script setup lang="ts">
import { computed, nextTick, onBeforeUnmount, onMounted, ref, watch } from 'vue';
import AppLayout from '../../Components/AppLayout.vue';
import Graph, { type GNode } from '../../Components/Topology/Graph.vue';
import GraphList from '../../Components/Topology/GraphList.vue';
import Legend from '../../Components/Topology/Legend.vue';
import LinkPanel from '../../Components/Topology/LinkPanel.vue';
import ManualLinkDialog from '../../Components/Topology/ManualLinkDialog.vue';
import NodePanel from '../../Components/Topology/NodePanel.vue';
import RefreshDialog from '../../Components/Topology/RefreshDialog.vue';
import SettingsDialog from '../../Components/Topology/SettingsDialog.vue';
import { ago, problemText, type Failure } from '../../lib/compliance';
import { callJson, query } from '../../lib/json';
import { startPolling } from '../../lib/polling';
import { fetchGraph, topologyBase, type GraphParams } from '../../lib/topology/api';
import { layoutForce } from '../../lib/topology/layoutForce';
import { layoutHierarchical, type Pos } from '../../lib/topology/layoutHierarchical';
import { CONFIDENCE_LABELS, NO_FILTERS, SOURCE_LABELS, applyFilters, dataIsLate, expandKey, nodeLabel, searchNodeIds, summaryText, type LinkFilters, type TopoGraph } from '../../lib/topology/model';

// Topologia (05-T6): grafo hierárquico e em teia com layout calculado NO NAVEGADOR (posições nunca vão ao SERVER). A WEB não reconcilia, não decide obsolescência, conflito,
// confiança nem vínculo: mostra o que o SERVER devolve (proveniência, confiança e instante de cada enlace; estado sempre com texto, não só cor) e o ETag do grafo é só
// validador de cache (304 mantém a tela). Papéis: a tela esconde o que o papel já negaria; o SERVER decide cada operação. Utilização de enlace não existe (P-52).
type User = { id: string; username: string; display_name: string; is_global_administrator: boolean };
const props = defineProps<{ user: User | null; organizationId: string; serverState: 'ready' | 'unavailable'; caps: { admin: boolean; operate: boolean; global: boolean }; focus: string | null }>();

type Mode = 'hier' | 'force' | 'list';
const MODES: { key: Mode; label: string }[] = [{ key: 'hier', label: 'Hierárquico' }, { key: 'force', label: 'Teia' }, { key: 'list', label: 'Lista' }];
const STORE = 'tarantula.topology.mode';
function storedMode(): Mode { try { const v = window.localStorage.getItem(STORE); return v === 'force' || v === 'list' ? v : 'hier'; } catch { return 'hier'; } }
const mode = ref<Mode>(storedMode());
watch(mode, (value) => { try { window.localStorage.setItem(STORE, value); } catch { /* preferência local: sem ela a tela funciona */ } });

// ---- dados
const graph = ref<TopoGraph | null>(null);
const etag = ref<string | null>(null);
const state = ref<'loading' | 'ready' | 'refused' | 'unavailable'>('loading');
const refusal = ref<Failure | null>(null);
const stale = ref(false);
const siteNames = ref<Record<string, string>>({});
const filters = ref<LinkFilters>({ ...NO_FILTERS });
const site = ref<string | null>(null);
const expand = ref<string | null>(null);
const focusId = ref<string | null>(props.focus);
const depth = ref(1);
const search = ref('');
const selectedNode = ref<string | null>(null);
const selectedCluster = ref<string | null>(null);
const selectedLink = ref<string | null>(null);
const dialog = ref<'manual' | 'refresh' | 'settings' | null>(null);
const prefill = ref<string | null>(null);
const notice = ref<string | null>(null);

const params = computed<GraphParams>(() => ({ site: site.value, focus: focusId.value, depth: depth.value, includeStale: !filters.value.hideStale, expand: expand.value }));
const paramsKey = computed(() => JSON.stringify(params.value));
let controller: AbortController | null = null;
async function load(force = false) {
  controller?.abort();
  controller = new AbortController();
  if (graph.value === null) state.value = 'loading';
  try {
    const reply = await fetchGraph(props.organizationId, params.value, force ? null : etag.value, controller.signal);
    if (reply.kind === 'not_modified') { stale.value = false; return true; }
    if (reply.kind === 'ok') { graph.value = reply.graph; etag.value = reply.etag; state.value = 'ready'; refusal.value = null; stale.value = false; return true; }
    if (reply.failure.state === 'refused') { state.value = 'refused'; refusal.value = reply.failure; graph.value = null; return true; }
    if (graph.value === null) state.value = 'unavailable'; else stale.value = true;
    return false;
  } catch { return true; /* consulta substituída por outra (AbortError) */ }
}
// Outra consulta (site, foco, expandir, ocultar obsoletos) NÃO reaproveita o ETag da anterior.
watch(paramsKey, () => { etag.value = null; selectedLink.value = null; void load(true); });

let stopPolling: (() => void) | null = null;
onMounted(async () => {
  void loadSites();
  stopPolling = startPolling({ baseMs: 30_000, immediate: true, tick: async () => ({ ok: await load() }), onState: (s) => { if (s.stale) stale.value = true; } });
});
onBeforeUnmount(() => { stopPolling?.(); controller?.abort(); });
async function loadSites() {
  const reply = await callJson<{ sites: { id: string; name: string }[] }>('GET', `${topologyBase(props.organizationId)}/pickers${query({ part: 'sites' })}`);
  if (reply.ok) siteNames.value = Object.fromEntries(reply.data.sites.map((s) => [s.id, s.name]));
}
const reload = () => load(true);

// ---- visão derivada (filtros do cliente sobre o que já foi carregado)
const view = computed(() => applyFilters(graph.value ?? { nodes: [], links: [] }, filters.value));
const clusters = computed(() => graph.value?.clusters ?? []);
const gnodes = computed<GNode[]>(() => (graph.value?.grouped
  ? clusters.value.map((c) => ({ id: `cluster:${expandKey(c)}`, label: `${c.site_id ? (siteNames.value[c.site_id] ?? c.site_id) : 'Sem site'}`, sub: `${c.managed_nodes + c.unmanaged_nodes} nós`, kind: 'cluster' as const }))
  : view.value.nodes.map((n) => ({ id: n.id, label: nodeLabel(n), kind: n.kind === 'asset' ? 'asset' as const : 'neighbor' as const, sub: n.mgmt_address ?? undefined }))));
const matches = computed(() => searchNodeIds(view.value.nodes, view.value.links, search.value));
const siteOptions = computed(() => Object.entries(siteNames.value).sort((a, b) => a[1].localeCompare(b[1])));
const labels = computed(() => { const map: Record<string, string> = {}; for (const n of view.value.nodes) if (n.asset_id) map[n.asset_id] = nodeLabel(n); return map; });

// ---- layout no cliente, com cache por revisão do grafo (ETag) + modo + consulta + filtros
const positions = ref<Map<string, Pos>>(new Map());
const layoutBusy = ref(false);
const cache = new Map<string, Map<string, Pos>>();
const layoutKey = computed(() => `${etag.value}|${mode.value}|${paramsKey.value}|${JSON.stringify(filters.value)}|${gnodes.value.length}`);
let ticket = 0;
watch([layoutKey, graph], async () => {
  if (!graph.value || mode.value === 'list') return;
  const key = layoutKey.value;
  const hit = etag.value ? cache.get(key) : undefined;
  if (hit) { positions.value = hit; return; }
  const mine = ++ticket;
  layoutBusy.value = gnodes.value.length > 150;
  await nextTick();
  setTimeout(() => {
    if (mine !== ticket) return;
    const dense = gnodes.value.length > 150;
    const nodes = gnodes.value.map((n) => ({ id: n.id }));
    const links = graph.value?.grouped ? [] : view.value.links.map((l) => ({ a: l.a.node_id, b: l.b.node_id }));
    const next = mode.value === 'force' ? layoutForce(nodes, links).positions : layoutHierarchical(nodes, links, dense ? { nodeGap: 64, layerGap: 80 } : { nodeGap: 152, layerGap: 110 });
    if (etag.value) { if (cache.size >= 8) cache.delete(cache.keys().next().value as string); cache.set(key, next); }
    positions.value = next;
    layoutBusy.value = false;
  }, 0);
}, { immediate: true });

// ---- seleção
const nodeSelected = computed(() => view.value.nodes.find((n) => n.id === selectedNode.value) ?? null);
const clusterSelected = computed(() => clusters.value.find((c) => expandKey(c) === selectedCluster.value) ?? null);
function pickNode(id: string) {
  selectedLink.value = null;
  if (id.startsWith('cluster:')) { selectedCluster.value = id.slice(8); selectedNode.value = null; } else { selectedNode.value = id; selectedCluster.value = null; }
}
const clear = () => { selectedNode.value = null; selectedCluster.value = null; selectedLink.value = null; };
function pickLink(id: string) { selectedLink.value = id; }
function selectFirstMatch() { const first = [...matches.value][0]; if (first) pickNode(first); }
const doExpand = (key: string) => { clear(); expand.value = key; };
function focusOn(id: string) { clear(); expand.value = null; focusId.value = id; }
function back() { clear(); expand.value = null; focusId.value = null; }
async function changed() { notice.value = null; await reload(); }

const subtitle = computed(() => (graph.value ? summaryText(graph.value, (u) => ago(u)) : 'Visão de conexões da organização'));
const late = computed(() => !!graph.value && dataIsLate(graph.value));
const countText = computed(() => (graph.value ? `${graph.value.grouped ? gnodes.value.length : view.value.nodes.length} ${graph.value.grouped ? 'sites' : 'nós'} · ${view.value.links.length} enlaces` : '—'));
const empty = computed(() => state.value === 'ready' && !!graph.value && graph.value.nodes.length === 0 && graph.value.clusters.length === 0);
const filtered = computed(() => view.value.hidden > 0);
const refreshTarget = computed(() => {
  const ids = [...new Set(view.value.nodes.filter((n) => n.kind === 'asset' && n.asset_id).map((n) => n.asset_id as string))];
  if (site.value && (graph.value?.truncated || ids.length > 50)) return { assetIds: null, siteId: site.value, text: `Todos os ativos do site ${siteNames.value[site.value] ?? site.value}` };
  return { assetIds: ids.slice(0, 50), siteId: null, text: ids.length > 50 ? `Os primeiros 50 dos ${ids.length} ativos visíveis (refine por site para cobrir todos)` : `${ids.length} ativo${ids.length === 1 ? '' : 's'} visíve${ids.length === 1 ? 'l' : 'is'}` };
});
const canRefresh = computed(() => props.caps.operate && (refreshTarget.value.assetIds === null || refreshTarget.value.assetIds.length > 0 || !!refreshTarget.value.siteId));
const unavailableText = computed(() => (refusal.value ? problemText(refusal.value) : 'O SERVER não respondeu como esperado. A topologia não é mostrada como vazia.'));
const listRef = ref<HTMLElement | null>(null);
</script>

<template>
  <AppLayout title="Topologia" :subtitle="subtitle" :user="user" :server-state="serverState">
    <div class="screen" data-screen-label="Topologia">
      <div class="toolbar topo-toolbar">
        <div class="topo-seg" role="group" aria-label="Visualização">
          <button v-for="m in MODES" :key="m.key" type="button" class="topo-seg-btn" :aria-pressed="mode === m.key" @click="mode = m.key">{{ m.label }}</button>
        </div>
        <form class="search topo-search" role="search" @submit.prevent="selectFirstMatch">
          <svg width="14" height="14" viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="1.75" stroke-linecap="round" aria-hidden="true"><circle cx="11" cy="11" r="7" /><path d="M20 20l-3.5-3.5" /></svg>
          <label class="sr-only" for="topo-search">Localizar nó por nome, endereço ou porta (nos dados carregados)</label>
          <input id="topo-search" v-model="search" type="search" maxlength="128" placeholder="Localizar nó…" autocomplete="off">
        </form>
        <Legend class="topo-legend-desktop" />
        <span class="spacer"></span>
        <span class="topo-ago" role="status">{{ graph?.latest_observation_at_unix_seconds ? `LLDP/CDP ${ago(graph.latest_observation_at_unix_seconds)}` : graph ? 'sem coleta de vizinhos' : '' }}</span>
        <button v-if="caps.admin" class="ui-btn ui-btn-outline" type="button" title="Obsolescência dos enlaces" @click="dialog = 'settings'">Obsolescência</button>
        <button v-if="caps.admin" class="ui-btn ui-btn-outline" type="button" @click="prefill = null; dialog = 'manual'">Novo enlace</button>
        <button v-if="caps.operate" class="ui-btn ui-btn-outline" type="button" :disabled="!canRefresh || state !== 'ready'" title="Pede a coleta de vizinhos (exige permissão de coleta)" @click="dialog = 'refresh'">Redescobrir</button>
      </div>

      <div class="topo-filters" role="group" aria-label="Filtros do grafo">
        <label class="topo-filter"><span>Site</span>
          <span class="ui-select"><select v-model="site" class="ui-input"><option :value="null">Todos</option><option v-for="[id, name] in siteOptions" :key="id" :value="id">{{ name }}</option></select></span></label>
        <label class="topo-filter"><span>Origem</span>
          <span class="ui-select"><select v-model="filters.source" class="ui-input"><option :value="null">Todas</option><option v-for="(text, key) in SOURCE_LABELS" :key="key" :value="key">{{ text }}</option></select></span></label>
        <label class="topo-filter"><span>Estado</span>
          <span class="ui-select"><select v-model="filters.state" class="ui-input"><option :value="null">Todos</option><option value="active">Ativo</option><option value="stale">Obsoleto</option><option value="conflict">Em conflito</option></select></span></label>
        <label class="topo-filter"><span>Confiança</span>
          <span class="ui-select"><select v-model="filters.confidence" class="ui-input"><option :value="null">Todas</option><option v-for="(text, key) in CONFIDENCE_LABELS" :key="key" :value="key">{{ text }}</option></select></span></label>
        <label class="check topo-check"><input v-model="filters.hideStale" type="checkbox"> Ocultar obsoletos</label>
      </div>

      <nav v-if="expand || focusId" class="topo-crumbs" aria-label="Nível do grafo">
        <button class="ui-btn ui-btn-outline" type="button" @click="back">← Visão geral</button>
        <span v-if="expand">Site: <strong>{{ expand === 'unassigned' ? 'Sem site' : (siteNames[expand] ?? expand) }}</strong></span>
        <template v-if="focusId"><span>Vizinhança de <strong class="mono">{{ view.nodes.find((n) => n.id === focusId || n.asset_id === focusId)?.name ?? focusId }}</strong></span>
          <label class="topo-filter topo-inline"><span>Profundidade</span><span class="ui-select"><select v-model.number="depth" class="ui-input"><option :value="1">1</option><option :value="2">2</option><option :value="3">3</option></select></span></label></template>
      </nav>

      <p v-if="notice" class="notice" data-tone="ok" role="status">{{ notice }}</p>
      <p v-if="stale && graph" class="notice" data-tone="warn" role="status">Não foi possível atualizar: os dados abaixo podem estar desatualizados.</p>
      <p v-if="late && graph" class="notice" data-tone="warn" role="status">Dados atrasados: a última observação de vizinhos foi {{ ago(graph.latest_observation_at_unix_seconds) }}. Os enlaces observados envelhecem e aparecem como obsoletos conforme o limite da organização.</p>
      <p v-if="graph?.truncated" class="notice" data-tone="warn" role="status">Mostrando parte do grafo: {{ graph.omitted_nodes }} nó{{ graph.omitted_nodes === 1 ? '' : 's' }} e {{ graph.omitted_links }} enlace{{ graph.omitted_links === 1 ? '' : 's' }} ficaram de fora. Refine por site ou use "Ver vizinhança" de um nó.</p>
      <p v-if="graph?.grouped" class="notice" data-tone="info" role="status">O grafo é grande ({{ graph.node_count }} nós): cada site é um nó. Escolha um site e use "Expandir site" para ver os nós e enlaces dele.</p>
      <p v-if="filtered && state === 'ready'" class="notice" role="status">{{ view.hidden }} enlace{{ view.hidden === 1 ? '' : 's' }} escondido{{ view.hidden === 1 ? '' : 's' }} pelos filtros (o filtro é sobre enlaces; nenhum equipamento some).</p>

      <div v-if="state === 'loading'" class="topo-grid" aria-busy="true">
        <div class="topo-canvas topo-skeleton" role="status"><span>Carregando a topologia…</span></div>
        <div class="topo-side"><div class="topo-card topo-skeleton-card"></div><div class="topo-card topo-skeleton-card"></div></div>
      </div>
      <div v-else-if="state === 'refused'" class="list-card"><div class="state" :class="{ 'state-error': refusal?.status !== 403 && refusal?.status !== 404 }" role="alert">
        <strong>{{ refusal?.status === 403 ? 'Sem permissão para ver a topologia' : refusal?.status === 404 ? 'Organização não encontrada' : 'O SERVER recusou a leitura' }}</strong>
        <span>{{ unavailableText }}</span></div></div>
      <div v-else-if="state === 'unavailable'" class="list-card"><div class="state state-error" role="alert"><strong>Não foi possível consultar a topologia</strong><span>{{ unavailableText }}</span>
        <button class="ui-btn ui-btn-outline" type="button" @click="reload">Tentar novamente</button></div></div>
      <div v-else-if="empty" class="list-card"><div class="state" role="status"><strong>Nenhum enlace conhecido</strong>
        <span>{{ caps.operate ? 'Use Redescobrir (requer permissão de coleta) para pedir a coleta de vizinhos' : 'A coleta de vizinhos (LLDP/CDP) ainda não trouxe enlaces' }}{{ caps.admin ? ' ou cadastre um enlace manual' : '' }}. Os vizinhos de cada ativo aparecem aqui depois da primeira coleta.</span>
        <button v-if="caps.admin" class="ui-btn ui-btn-outline" type="button" @click="prefill = null; dialog = 'manual'">Novo enlace manual</button></div></div>

      <div v-else-if="state === 'ready' && graph" class="topo-grid">
        <div class="topo-main">
          <div v-if="layoutBusy" class="topo-canvas topo-skeleton" role="status"><span>Calculando o layout de {{ gnodes.length }} nós…</span></div>
          <!-- O grafo fica montado (só escondido) enquanto o layout novo é calculado: desmontá-lo perderia a vista (zoom e posição) a cada atualização de 30 s (B7). -->
          <Graph v-if="mode !== 'list'" v-show="!layoutBusy" :nodes="gnodes" :links="graph.grouped ? [] : view.links" :positions="positions" :fit-key="`${mode}|${paramsKey}`" :selected-node="selectedCluster ? `cluster:${selectedCluster}` : selectedNode" :selected-link="selectedLink"
            :matches="matches" :busy="layoutBusy" :count-text="countText" @select-node="pickNode" @select-link="pickLink" @clear="clear" />
          <div v-else ref="listRef"><GraphList :nodes="view.nodes" :links="graph.grouped ? [] : view.links" :clusters="clusters" :site-names="siteNames" :matches="matches" :search="search.trim() !== ''" :selected-node="selectedNode" :selected-link="selectedLink"
            @select-node="pickNode" @select-link="pickLink" @expand="doExpand" /></div>
          <p v-if="search.trim() && mode !== 'list'" class="topo-hint" role="status">{{ matches.size }} nó{{ matches.size === 1 ? '' : 's' }} encontrado{{ matches.size === 1 ? '' : 's' }}{{ matches.size ? ' (destacados); Enter seleciona o primeiro' : ' nos dados carregados' }}.</p>
        </div>
        <div class="topo-aside">
          <LinkPanel v-if="selectedLink" :key="selectedLink" :organization-id="organizationId" :link-id="selectedLink" :can-manage="caps.admin" @close="selectedLink = null" @changed="changed" @select-node="pickNode" />
          <NodePanel :organization-id="organizationId" :node="nodeSelected" :cluster="clusterSelected" :links="view.links" :site-names="siteNames" :can-manage="caps.admin" :selected-link="selectedLink"
            @select-link="pickLink" @expand="doExpand" @focus="focusOn" @changed="changed" @manual-link="(id) => { prefill = id; dialog = 'manual'; }" />
        </div>
      </div>
    </div>

    <ManualLinkDialog v-if="dialog === 'manual'" :organization-id="organizationId" :nodes="graph?.nodes ?? []" :prefill-node="prefill" @close="dialog = null" @created="dialog = null; notice = 'Enlace manual criado.'; changed()" />
    <RefreshDialog v-if="dialog === 'refresh'" :organization-id="organizationId" :asset-ids="refreshTarget.assetIds" :site-id="refreshTarget.siteId" :labels="labels" :scope-text="refreshTarget.text" @close="dialog = null" @accepted="notice = 'Coleta de vizinhos pedida. Os enlaces novos aparecem quando o AGENT terminar.'" />
    <SettingsDialog v-if="dialog === 'settings'" :organization-id="organizationId" @close="dialog = null" @saved="changed" />
  </AppLayout>
</template>
