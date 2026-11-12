<script setup lang="ts">
import { computed, onMounted, ref } from 'vue';
import { Link } from '@inertiajs/vue3';
import LinkKind from './Topology/LinkKind.vue';
import RefreshDialog from './Topology/RefreshDialog.vue';
import { ago, problemText, type Failure } from '../lib/compliance';
import { callJson } from '../lib/json';
import { confidenceLabel, sourceLabel, type TopoLink } from '../lib/topology/model';

// Vizinhos do ativo (05-T10; mockup: cartão "Vizinhos" com "Ver na topologia"). Vem de `GET assets/{a}/neighbors` (`topology.read`: todo membro): porta local → vizinho:porta remota,
// origem, confiança, estado derivado pelo SERVER (obsoleto/conflito) e "visto há". Nome e porta do vizinho são DADO de equipamento: texto. Redescobrir pede a coleta de vizinhos
// deste ativo; a recusa do SERVER aparece com o motivo (inclusive AGENT desatualizado). A tela não calcula nada do estado.
const props = defineProps<{ organizationId: string; assetId: string; hostname: string; canRefresh: boolean }>();
const links = ref<TopoLink[]>([]);
const lastRefresh = ref<number | null>(null);
const state = ref<'loading' | 'ready' | 'forbidden' | 'not_found' | 'unavailable'>('loading');
const failure = ref<string | null>(null);
const dialog = ref(false);
const now = Math.floor(Date.now() / 1000);
const base = computed(() => `/organizations/${encodeURIComponent(props.organizationId)}`);

async function load() {
  state.value = 'loading';
  const reply = await callJson<{ links: TopoLink[]; last_refresh_at_unix_seconds: number | null }>('GET', `${base.value}/assets/${encodeURIComponent(props.assetId)}/neighbors`);
  if (reply.ok) { links.value = reply.data.links; lastRefresh.value = reply.data.last_refresh_at_unix_seconds; state.value = 'ready'; return; }
  failure.value = problemText(reply as Failure);
  state.value = reply.state === 'refused' && reply.status === 403 ? 'forbidden' : reply.state === 'refused' && reply.status === 404 ? 'not_found' : 'unavailable';
}
onMounted(load);

const side = (l: TopoLink) => (l.a.asset_id === props.assetId ? { own: l.a, other: l.b } : { own: l.b, other: l.a });
const hasProblem = computed(() => links.value.some((l) => l.stale || l.state === 'conflict'));
</script>

<template>
  <section class="topo-card" aria-labelledby="nb-title">
    <div class="topo-card-head">
      <h3 id="nb-title" class="topo-card-title">Vizinhos <span v-if="state === 'ready'" class="tool-muted">· {{ links.length }}</span></h3>
      <div class="topo-actions">
        <button v-if="canRefresh" class="ui-btn ui-btn-outline topo-sm" type="button" title="Pede ao AGENT a coleta de vizinhos deste ativo (exige permissão de coleta)" @click="dialog = true">Redescobrir</button>
        <Link class="topo-sm-link" :href="`${base}/topology?focus=${encodeURIComponent(assetId)}`">Ver na topologia</Link>
      </div>
    </div>
    <p v-if="state === 'loading'" class="topo-hint" role="status">Carregando os vizinhos…</p>
    <div v-else-if="state === 'forbidden' || state === 'not_found'" class="state" role="status"><strong>{{ state === 'forbidden' ? 'Sem permissão para ver os vizinhos' : 'Ativo não encontrado' }}</strong><span>{{ failure }}</span></div>
    <div v-else-if="state === 'unavailable'" class="state state-error" role="alert"><strong>Não foi possível consultar os vizinhos</strong><span>{{ failure }}</span><button class="ui-btn ui-btn-outline" type="button" @click="load">Tentar novamente</button></div>
    <template v-else>
      <p v-if="lastRefresh" class="topo-hint">Última coleta de vizinhos concluída {{ ago(lastRefresh, now) }}: a idade dos dados é a desta coleta; enlaces que o SERVER considera obsoletos aparecem marcados.</p>
      <p v-if="hasProblem" class="notice" data-tone="warn" role="status">Há enlaces obsoletos ou em conflito (marcados abaixo). A decisão é feita na Topologia, por um administrador.</p>
      <div v-if="links.length === 0" class="state" role="status"><strong>{{ lastRefresh ? 'Nenhum vizinho nesta coleta' : 'Ainda não há coleta de vizinhos' }}</strong>
        <span>{{ lastRefresh ? 'O equipamento não anunciou vizinhos (LLDP/CDP) na última coleta.' : (canRefresh ? 'Use Redescobrir para pedir a primeira coleta (exige permissão de coleta).' : 'A primeira coleta de vizinhos ainda não aconteceu.') }}</span></div>
      <div v-else class="topo-table-wrap">
        <table class="topo-table">
          <caption class="sr-only">Vizinhos de {{ hostname }}</caption>
          <thead><tr><th scope="col">Porta local → vizinho:porta</th><th scope="col">Origem</th><th scope="col">Confiança</th><th scope="col">Estado</th><th scope="col">Visto</th></tr></thead>
          <tbody>
            <tr v-for="l in links" :key="l.id">
              <th scope="row"><span class="mono">{{ side(l).own.port }}</span> → <span class="mono ellipsis topo-end" :title="`${side(l).other.name ?? side(l).other.node_id}:${side(l).other.port}`">{{ side(l).other.name ?? side(l).other.node_id }}:{{ side(l).other.port }}</span></th>
              <td>{{ sourceLabel(l.source) }}</td><td>{{ confidenceLabel(l.confidence) }}</td><td><LinkKind :link="l" /></td><td>{{ ago(l.last_observed_at_unix_seconds, now) }}</td>
            </tr>
          </tbody>
        </table>
      </div>
    </template>
    <RefreshDialog v-if="dialog" :organization-id="organizationId" :asset-ids="[assetId]" :site-id="null" :labels="{ [assetId]: hostname }" :scope-text="`Ativo ${hostname}`" @close="dialog = false" @accepted="load" />
  </section>
</template>
