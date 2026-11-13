<script setup lang="ts">
import { computed, ref, watch } from 'vue';
import LinkKind from './LinkKind.vue';
import { ago } from '../../lib/compliance';
import { confidenceLabel, degrees, nodeLabel, sourceLabel, expandKey, type TopoCluster, type TopoLink, type TopoNode } from '../../lib/topology/model';

// Ver como lista (05-T6): a alternativa ACESSÍVEL ao grafo, por teclado e leitor de tela (tabelas nativas, botões reais), útil acima de centenas de nós. Usa os mesmos
// dados e filtros da tela; a lista é paginada no cliente (100 linhas por vez) para não pesar o DOM. É um acréscimo de acessibilidade fora do mockup (vai para revisão).
const props = defineProps<{ nodes: TopoNode[]; links: TopoLink[]; clusters: TopoCluster[]; siteNames: Record<string, string>; matches: Set<string>; search: boolean; selectedNode: string | null; selectedLink: string | null }>();
const emit = defineEmits<{ 'select-node': [id: string]; 'select-link': [id: string]; expand: [key: string] }>();
const STEP = 100;
const nodeLimit = ref(STEP);
const linkLimit = ref(STEP);
watch(() => [props.nodes, props.links], () => { nodeLimit.value = STEP; linkLimit.value = STEP; });
const now = Math.floor(Date.now() / 1000);
const degree = computed(() => degrees(props.links));
const names = computed(() => new Map(props.nodes.map((n) => [n.id, nodeLabel(n)])));
const shownNodes = computed(() => (props.search ? props.nodes.filter((n) => props.matches.has(n.id)) : props.nodes));
const siteName = (id: string | null) => (id ? (props.siteNames[id] ?? id) : 'Sem site');
const end = (e: { node_id: string; name: string | null; port: string }) => `${e.name ?? names.value.get(e.node_id) ?? e.node_id} · ${e.port}`;
</script>

<template>
  <div class="topo-list">
    <section v-if="clusters.length" aria-labelledby="topo-list-sites">
      <h3 id="topo-list-sites" class="topo-list-title">Sites <span class="topo-list-count">{{ clusters.length }}</span></h3>
      <div class="topo-table-wrap">
        <table class="topo-table">
          <thead><tr><th scope="col">Site</th><th scope="col">Gerenciados</th><th scope="col">Vizinhos não gerenciados</th><th scope="col"><span class="sr-only">Ação</span></th></tr></thead>
          <tbody>
            <tr v-for="c in clusters" :key="expandKey(c)">
              <th scope="row">{{ siteName(c.site_id) }}</th><td class="mono">{{ c.managed_nodes }}</td><td class="mono">{{ c.unmanaged_nodes }}</td>
              <td><button class="ui-btn ui-btn-outline" type="button" @click="emit('expand', expandKey(c))">Expandir site<span class="sr-only"> {{ siteName(c.site_id) }}</span></button></td>
            </tr>
          </tbody>
        </table>
      </div>
    </section>

    <section v-if="nodes.length" aria-labelledby="topo-list-nodes">
      <h3 id="topo-list-nodes" class="topo-list-title">Nós <span class="topo-list-count">{{ shownNodes.length }}</span></h3>
      <div class="topo-table-wrap">
        <table class="topo-table">
          <thead><tr><th scope="col">Nome</th><th scope="col">Tipo</th><th scope="col">Site</th><th scope="col">Endereço de gestão</th><th scope="col">Enlaces</th><th scope="col"><span class="sr-only">Ação</span></th></tr></thead>
          <tbody>
            <tr v-for="n in shownNodes.slice(0, nodeLimit)" :key="n.id" :data-selected="n.id === selectedNode || undefined">
              <th scope="row" class="mono ellipsis o5-data" :title="nodeLabel(n)">{{ nodeLabel(n) }}</th>
              <td>{{ n.kind === 'asset' ? 'Gerenciado' : 'Vizinho não gerenciado' }}</td>
              <td>{{ siteName(n.site_id) }}</td>
              <td class="mono o5-data">{{ n.mgmt_address ?? '—' }}</td>
              <td class="mono">{{ degree.get(n.id) ?? 0 }}</td>
              <td><button class="ui-btn ui-btn-outline" type="button" :aria-pressed="n.id === selectedNode" @click="emit('select-node', n.id)">Detalhes<span class="sr-only"> de {{ nodeLabel(n) }}</span></button></td>
            </tr>
          </tbody>
        </table>
      </div>
      <button v-if="shownNodes.length > nodeLimit" class="ui-btn ui-btn-outline topo-more" type="button" @click="nodeLimit += STEP">Mostrar mais nós ({{ shownNodes.length - nodeLimit }} restantes)</button>
    </section>

    <section v-if="links.length" aria-labelledby="topo-list-links">
      <h3 id="topo-list-links" class="topo-list-title">Enlaces <span class="topo-list-count">{{ links.length }}</span></h3>
      <div class="topo-table-wrap">
        <table class="topo-table">
          <thead><tr><th scope="col">Pontas</th><th scope="col">Proveniência</th><th scope="col">Origem</th><th scope="col">Confiança</th><th scope="col">Visto</th><th scope="col"><span class="sr-only">Ação</span></th></tr></thead>
          <tbody>
            <tr v-for="l in links.slice(0, linkLimit)" :key="l.id" :data-selected="l.id === selectedLink || undefined">
              <th scope="row"><span class="mono ellipsis topo-end o5-data" :title="end(l.a)">{{ end(l.a) }}</span> <span aria-hidden="true">↔</span><span class="sr-only"> ligado a </span> <span class="mono ellipsis topo-end o5-data" :title="end(l.b)">{{ end(l.b) }}</span></th>
              <td><LinkKind :link="l" /></td>
              <td>{{ sourceLabel(l.source) }}</td>
              <td>{{ confidenceLabel(l.confidence) }}</td>
              <td>{{ ago(l.last_observed_at_unix_seconds, now) }}</td>
              <td><button class="ui-btn ui-btn-outline" type="button" :aria-pressed="l.id === selectedLink" @click="emit('select-link', l.id)">Detalhes<span class="sr-only"> do enlace de {{ end(l.a) }}</span></button></td>
            </tr>
          </tbody>
        </table>
      </div>
      <button v-if="links.length > linkLimit" class="ui-btn ui-btn-outline topo-more" type="button" @click="linkLimit += STEP">Mostrar mais enlaces ({{ links.length - linkLimit }} restantes)</button>
    </section>
  </div>
</template>
