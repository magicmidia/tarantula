<script setup lang="ts">
import { computed, ref, watch } from 'vue';
import { Link } from '@inertiajs/vue3';
import LinkKind from './LinkKind.vue';
import StatusPill from '../StatusPill.vue';
import { ago, problemText, type Failure } from '../../lib/compliance';
import { callJson, mutate, query } from '../../lib/json';
import { topologyBase } from '../../lib/topology/api';
import { confidenceLabel, expandKey, linksOf, nodeLabel, sourceLabel, type TopoCluster, type TopoLink, type TopoNode } from '../../lib/topology/model';

// Painel do nó selecionado (mockup: cartão do nó + "Enlaces de <nó>"). Tudo vem da API: nome, tipo, site, estado do vínculo e enlaces com proveniência, confiança e instante.
// Leitor (L4): o vizinho não gerenciado chega sem endereço de gestão e sem chassi: a tela mostra o que vier, sem placeholder inventado. Vincular/desvincular só para quem o
// papel permite (dica de interface); o SERVER decide e a recusa aparece com o código.
const props = defineProps<{ organizationId: string; node: TopoNode | null; cluster: TopoCluster | null; links: TopoLink[]; siteNames: Record<string, string>; canManage: boolean; selectedLink: string | null }>();
const emit = defineEmits<{ 'select-link': [id: string]; expand: [key: string]; focus: [id: string]; changed: []; 'manual-link': [id: string] }>();

const now = Math.floor(Date.now() / 1000);
const mine = computed(() => (props.node ? linksOf(props.links, props.node.id) : []));
const names = computed(() => {
  const map = new Map<string, string>();
  for (const l of props.links) for (const e of [l.a, l.b]) if (e.name) map.set(e.node_id, e.name);
  return map;
});
const other = (l: TopoLink) => (props.node && l.a.node_id === props.node.id ? { end: l.b, own: l.a } : { end: l.a, own: l.b });
const siteLabel = computed(() => (props.node?.site_id ? (props.siteNames[props.node.site_id] ?? props.node.site_id) : 'Sem site'));
const assetHref = computed(() => (props.node?.asset_id || props.node?.bound_asset_id ? `/organizations/${encodeURIComponent(props.organizationId)}/assets/${encodeURIComponent((props.node.asset_id ?? props.node.bound_asset_id) as string)}` : null));
const unmanaged = computed(() => props.node?.kind === 'neighbor');
const bound = computed(() => unmanaged.value && !!props.node?.bound_asset_id);
const suggested = computed(() => props.node?.suggested_asset_id ?? null);

// --- vincular / desvincular (administrador)
const assetQuery = ref('');
const found = ref<{ id: string; hostname: string; display_name: string | null; management_ip: string | null }[]>([]);
const choice = ref('');
const busy = ref(false);
const problem = ref<string | null>(null);
const done = ref<string | null>(null);
watch(() => props.node?.id, () => { assetQuery.value = ''; found.value = []; choice.value = props.node?.suggested_asset_id ?? ''; problem.value = null; done.value = null; }, { immediate: true });
async function search() {
  const reply = await callJson<{ assets: typeof found.value }>('GET', `${topologyBase(props.organizationId)}/pickers${query({ part: 'assets', q: assetQuery.value.trim() })}`);
  if (reply.ok) found.value = reply.data.assets; else problem.value = problemText(reply as Failure);
}
async function bind() {
  if (!props.node || !choice.value) return;
  busy.value = true; problem.value = null; done.value = null;
  const reply = await mutate<{ node_id: string }>(`topo-bind:${props.node.id}`, 'POST', `${topologyBase(props.organizationId)}/nodes/${encodeURIComponent(props.node.id)}/bind`, { asset_id: choice.value });
  busy.value = false;
  if (reply.ok) { done.value = 'Vizinho vinculado ao ativo. Os enlaces dele passaram para o ativo.'; emit('changed'); } else problem.value = problemText(reply);
}
async function unbind() {
  if (!props.node) return;
  busy.value = true; problem.value = null; done.value = null;
  const reply = await mutate(`topo-unbind:${props.node.id}`, 'POST', `${topologyBase(props.organizationId)}/nodes/${encodeURIComponent(props.node.id)}/unbind`, {});
  busy.value = false;
  if (reply.ok) { done.value = 'Vínculo desfeito. Uma observação posterior pode vinculá-lo de novo por evidência.'; emit('changed'); } else problem.value = problemText(reply);
}
</script>

<template>
  <div class="topo-side">
    <section v-if="cluster" class="topo-card" aria-labelledby="topo-node-title">
      <div class="topo-card-head">
        <span class="topo-badge" aria-hidden="true"><svg width="20" height="20" viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="1.75" stroke-linecap="round" stroke-linejoin="round"><path d="M12 12a3 3 0 100-6 3 3 0 000 6zM5 21a2 2 0 100-4 2 2 0 000 4zM19 21a2 2 0 100-4 2 2 0 000 4zM12 12v3M12 15l-6 3M12 15l6 3" /></svg></span>
        <div class="topo-card-id"><h2 id="topo-node-title" class="topo-name">{{ cluster.site_id ? (siteNames[cluster.site_id] ?? cluster.site_id) : 'Sem site' }}</h2><div class="topo-sub">Agrupamento por site (grafo grande)</div></div>
      </div>
      <dl class="topo-kv">
        <div><dt>Gerenciados</dt><dd class="mono">{{ cluster.managed_nodes }}</dd></div>
        <div><dt>Vizinhos não gerenciados</dt><dd class="mono">{{ cluster.unmanaged_nodes }}</dd></div>
      </dl>
      <button class="ui-btn ui-btn-primary" type="button" @click="emit('expand', expandKey(cluster))">Expandir site</button>
    </section>

    <template v-else-if="node">
      <section class="topo-card" aria-labelledby="topo-node-title">
        <div class="topo-card-head">
          <span class="topo-badge" aria-hidden="true"><svg width="20" height="20" viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="1.75" stroke-linecap="round" stroke-linejoin="round"><path :d="unmanaged ? 'M12 3a9 9 0 100 18 9 9 0 000-18zM9.5 9.5a2.5 2.5 0 114 2c-.9.6-1.5 1-1.5 2M12 17h.01' : 'M3 4h18v7H3zM3 13h18v7H3z'" /></svg></span>
          <div class="topo-card-id">
            <h2 id="topo-node-title" class="topo-name o5-data" :title="nodeLabel(node)">{{ nodeLabel(node) }}</h2>
            <div v-if="node.mgmt_address" class="topo-sub mono o5-data">{{ node.mgmt_address }}</div>
          </div>
        </div>
        <div class="topo-pills">
          <StatusPill :tone="unmanaged ? 'warn' : 'acc'" :label="unmanaged ? (bound ? 'Vizinho vinculado' : 'Vizinho não gerenciado') : 'Ativo gerenciado'" />
          <span class="pill-role muted">{{ siteLabel }}</span>
        </div>
        <dl class="topo-kv">
          <div><dt>Último visto</dt><dd class="mono">{{ ago(node.last_seen_at_unix_seconds, now) }}</dd></div>
          <div><dt>Enlaces</dt><dd class="mono">{{ mine.length }}</dd></div>
          <div v-if="node.chassis_id"><dt>Chassi</dt><dd class="mono o5-data">{{ node.chassis_id }}</dd></div>
          <div v-if="bound"><dt>Vinculado por</dt><dd>{{ node.bound_by === 'manual' ? 'decisão manual' : node.bound_by === 'evidence' ? 'evidência' : (node.bound_by ?? '—') }}</dd></div>
        </dl>
        <div class="topo-actions">
          <Link v-if="assetHref" class="ui-btn ui-btn-primary topo-grow" :href="assetHref">Abrir detalhe</Link>
          <button class="ui-btn ui-btn-outline" type="button" title="Mostra só este nó e a vizinhança" @click="emit('focus', node.id)">Ver vizinhança</button>
          <button v-if="canManage" class="ui-btn ui-btn-outline" type="button" @click="emit('manual-link', node.id)">Novo enlace daqui</button>
        </div>
        <p v-if="unmanaged && !node.mgmt_address" class="topo-hint">Sem endereço de gestão para a sua conta: o SERVER não o informa a leitores.</p>
      </section>

      <section v-if="unmanaged && canManage" class="topo-card" aria-labelledby="topo-bind-title">
        <h3 id="topo-bind-title" class="topo-card-title">{{ bound ? 'Vínculo com ativo' : 'Vincular a um ativo' }}</h3>
        <template v-if="bound">
          <p class="topo-hint">Desfazer só limpa o vínculo; os enlaces já movidos ficam no ativo.</p>
          <button class="ui-btn ui-btn-outline" type="button" :disabled="busy" @click="unbind">{{ busy ? 'Desvinculando…' : 'Desvincular do ativo' }}</button>
        </template>
        <template v-else>
          <p v-if="node.suggested_asset_id" class="topo-hint">Sugestão do SERVER (sem efeito no grafo até você confirmar): <span class="mono">{{ node.suggested_asset_id }}</span>.</p>
          <form class="topo-search-row" role="search" @submit.prevent="search">
            <label class="sr-only" for="topo-bind-q">Buscar ativo pelo nome</label>
            <input id="topo-bind-q" v-model="assetQuery" class="ui-input" type="search" maxlength="128" placeholder="Buscar ativo pelo nome">
            <button class="ui-btn ui-btn-outline" type="submit">Buscar</button>
          </form>
          <div class="ui-select" v-if="found.length || node.suggested_asset_id">
            <label class="sr-only" for="topo-bind-choice">Ativo</label>
            <select id="topo-bind-choice" v-model="choice" class="ui-input">
              <option v-if="suggested && !found.some((a) => a.id === suggested)" :value="suggested">Sugerido ({{ suggested }})</option>
              <option v-for="a in found" :key="a.id" :value="a.id">{{ a.hostname }}{{ a.management_ip ? ` · ${a.management_ip}` : '' }}</option>
            </select>
          </div>
          <button class="ui-btn ui-btn-primary" type="button" :disabled="busy || !choice" @click="bind">{{ busy ? 'Vinculando…' : 'Vincular a este ativo' }}</button>
        </template>
        <p v-if="problem" class="notice" data-tone="err" role="alert">{{ problem }}</p>
        <p v-if="done" class="notice" data-tone="ok" role="status">{{ done }}</p>
      </section>

      <section class="topo-card topo-flush" aria-labelledby="topo-links-title">
        <h3 id="topo-links-title" class="topo-card-title topo-card-pad">Enlaces de {{ nodeLabel(node) }}</h3>
        <p v-if="mine.length === 0" class="topo-empty">Nenhum enlace visível para este nó com os filtros atuais.</p>
        <ul v-else class="topo-linklist">
          <li v-for="l in mine" :key="l.id">
            <button class="topo-linkrow" type="button" :aria-pressed="l.id === selectedLink" @click="emit('select-link', l.id)">
              <span class="topo-linkrow-main">
                <span class="mono ellipsis o5-data" :title="other(l).end.name ?? names.get(other(l).end.node_id) ?? other(l).end.node_id">{{ other(l).end.name ?? names.get(other(l).end.node_id) ?? other(l).end.node_id }}</span>
                <span class="topo-sub"><span class="mono o5-data">{{ other(l).own.port }}</span> ↔ <span class="mono o5-data">{{ other(l).end.port }}</span> · {{ sourceLabel(l.source) }} · confiança {{ confidenceLabel(l.confidence).toLowerCase() }}</span>
              </span>
              <span class="topo-linkrow-side"><LinkKind :link="l" /><span class="topo-sub">visto {{ ago(l.last_observed_at_unix_seconds, now) }}</span></span>
            </button>
          </li>
        </ul>
      </section>
    </template>

    <section v-else class="topo-card" aria-live="polite">
      <h2 class="topo-card-title">Nenhum nó selecionado</h2>
      <p class="topo-hint">Escolha um nó no grafo (ou em Ver como lista) para ver seus enlaces, a proveniência e o instante de cada observação.</p>
    </section>
  </div>
</template>
