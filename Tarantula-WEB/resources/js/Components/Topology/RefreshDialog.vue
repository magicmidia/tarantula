<script setup lang="ts">
import { computed, onMounted, ref } from 'vue';
import ModalDialog from '../ModalDialog.vue';
import { problemText, type Failure } from '../../lib/compliance';
import { callJson, mutate, query } from '../../lib/json';
import { topologyBase } from '../../lib/topology/api';
import { refusedText } from '../../lib/topology/model';

// Redescobrir (refresh): um job de coleta de vizinhos por ativo; o SERVER decide POR ATIVO (grant com escopo e validade, AGENT que atende, modelo, versão do AGENT) e devolve os
// aceitos e os recusados com o motivo. A WEB não adivinha o grant: mostra a resposta. O modelo é escolhido da lista de modelos publicados (ainda não há vínculo ativo-modelo).
const props = defineProps<{ organizationId: string; assetIds: string[] | null; siteId: string | null; labels: Record<string, string>; scopeText: string }>();
const emit = defineEmits<{ close: []; accepted: [] }>();

type Model = { model_sha256: string; model_id: string; version: number; vendor: string | null; platform: string | null };
const models = ref<Model[]>([]);
const loading = ref(true);
const loadFailure = ref<string | null>(null);
const chosen = ref('');
const busy = ref(false);
const problem = ref<string | null>(null);
const result = ref<{ accepted: { asset_id: string; job_id: string }[]; refused: { asset_id: string; reason: string }[] } | null>(null);
const outdated = computed(() => result.value?.refused.some((r) => r.reason === 'agent_outdated') ?? false);

onMounted(async () => {
  const reply = await callJson<{ models: Model[] }>('GET', `${topologyBase(props.organizationId)}/pickers${query({ part: 'models' })}`);
  loading.value = false;
  if (reply.ok) { models.value = reply.data.models; chosen.value = reply.data.models[0]?.model_sha256 ?? ''; } else loadFailure.value = problemText(reply as Failure);
});

async function submit() {
  busy.value = true; problem.value = null; result.value = null;
  const target = props.assetIds ? { asset_ids: props.assetIds } : { site_id: props.siteId };
  const reply = await mutate<{ id: string; accepted: { asset_id: string; job_id: string }[]; refused: { asset_id: string; reason: string }[] }>('topo-refresh', 'POST', `${topologyBase(props.organizationId)}/refresh`, { model_sha256: chosen.value, ...target });
  busy.value = false;
  if (reply.ok) { result.value = { accepted: reply.data.accepted, refused: reply.data.refused }; if (reply.data.accepted.length > 0) emit('accepted'); return; }
  const refused = (reply as Failure & { refused?: { asset_id: string; reason: string }[] }).refused;
  if (refused?.length) result.value = { accepted: [], refused };
  problem.value = refused?.length ? 'Nenhum ativo entrou: o SERVER recusou todos (motivos abaixo).' : problemText(reply);
}
const label = (id: string) => props.labels[id] ?? id;
</script>

<template>
  <ModalDialog title="Redescobrir vizinhos" :subtitle="scopeText" @close="emit('close')">
    <form @submit.prevent="submit">
      <div class="dlg-body">
        <p class="wide topo-hint">Pede ao AGENT uma coleta de vizinhos (LLDP/CDP) por ativo. Cada ativo só entra se a sua permissão de coleta (com escopo e validade) cobrir; os demais voltam com o motivo.</p>
        <p v-if="loading" class="wide" role="status">Carregando os modelos publicados…</p>
        <p v-else-if="loadFailure" class="notice wide" data-tone="err" role="alert">{{ loadFailure }}</p>
        <p v-else-if="models.length === 0" class="notice wide" data-tone="warn" role="status">O SERVER não tem modelos publicados. Sem um modelo que colete vizinhos não há como redescobrir.</p>
        <div v-else class="field wide"><label for="topo-refresh-model">Modelo de equipamento</label>
          <div class="ui-select"><select id="topo-refresh-model" v-model="chosen" class="ui-input"><option v-for="m in models" :key="m.model_sha256" :value="m.model_sha256">{{ m.model_id }} v{{ m.version }}{{ m.vendor ? ` · ${m.vendor}` : '' }}{{ m.platform ? ` · ${m.platform}` : '' }}</option></select></div>
          <p class="field-hint">O mesmo modelo vale para todos os ativos deste pedido; um ativo de outro modelo volta como "o modelo não coleta vizinhos".</p></div>
        <p v-if="problem" class="notice wide" data-tone="err" role="alert">{{ problem }}</p>
        <div v-if="result" class="wide topo-result" role="status">
          <p v-if="result.accepted.length"><strong>{{ result.accepted.length }}</strong> coleta{{ result.accepted.length === 1 ? '' : 's' }} aceita{{ result.accepted.length === 1 ? '' : 's' }}. Os vizinhos aparecem quando o AGENT terminar; atualize o grafo depois.</p>
          <p v-if="result.refused.length"><strong>{{ result.refused.length }}</strong> recusado{{ result.refused.length === 1 ? '' : 's' }}:</p>
          <ul v-if="result.refused.length" class="topo-refused"><li v-for="r in result.refused" :key="r.asset_id"><span class="mono">{{ label(r.asset_id) }}</span>: {{ refusedText(r.reason) }}</li></ul>
          <p v-if="outdated" class="notice" data-tone="warn">AGENT desatualizado: este AGENT ainda não negocia o protocolo de coleta de vizinhos. Atualize-o e peça de novo.</p>
        </div>
      </div>
      <div class="dlg-foot">
        <span></span>
        <div class="dlg-actions">
          <button class="ui-btn ui-btn-outline ui-btn-lg" type="button" @click="emit('close')">{{ result ? 'Fechar' : 'Cancelar' }}</button>
          <button class="ui-btn ui-btn-primary ui-btn-lg" type="submit" :disabled="busy || !chosen">{{ busy ? 'Enviando…' : result ? 'Pedir de novo' : 'Redescobrir' }}</button>
        </div>
      </div>
    </form>
  </ModalDialog>
</template>
