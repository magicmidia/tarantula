<script setup lang="ts">
import { computed, ref, watch } from 'vue';
import LinkKind from './LinkKind.vue';
import { ago, problemText, type Failure } from '../../lib/compliance';
import { callJson, mutate } from '../../lib/json';
import { topologyBase } from '../../lib/topology/api';
import { STATE_LABELS, confidenceLabel, sourceLabel, type TopoLink } from '../../lib/topology/model';

// Enlace selecionado: pontas, origem, confiança, ESTADO (com texto), quem observou cada ponta e as últimas observações (até 20, do SERVER). Decidir conflito, apagar (só manual)
// e editar a nota são do administrador (dica de interface; o SERVER decide e a recusa, 403/409/412, aparece com o código). Nota e portas vêm de equipamento/pessoa: texto.
type Observation = { reporter_asset_id: string; source: string; complete: boolean; local_port: string; remote_port: string; remote_chassis_id: string | null; remote_mgmt_address: string | null; observed_at_unix_seconds: number };
type Detail = TopoLink & { observations: Observation[] };
const props = defineProps<{ organizationId: string; linkId: string; canManage: boolean }>();
const emit = defineEmits<{ close: []; changed: []; 'select-node': [id: string] }>();

const now = Math.floor(Date.now() / 1000);
const link = ref<Detail | null>(null);
const loading = ref(true);
const failure = ref<string | null>(null);
const problem = ref<string | null>(null);
const done = ref<string | null>(null);
const busy = ref(false);
const note = ref('');
const decision = ref<'accept' | 'reject' | null>(null);
const decisionNote = ref('');
const deleting = ref(false);
const base = computed(() => `${topologyBase(props.organizationId)}/links/${encodeURIComponent(props.linkId)}`);

async function load() {
  loading.value = true; failure.value = null;
  const reply = await callJson<{ link: Detail }>('GET', base.value);
  loading.value = false;
  if (reply.ok) { link.value = reply.data.link; note.value = reply.data.link.note ?? ''; } else { link.value = null; failure.value = problemText(reply as Failure); }
}
watch(() => props.linkId, () => { problem.value = null; done.value = null; decision.value = null; deleting.value = false; void load(); }, { immediate: true });

const isManual = computed(() => link.value?.source === 'manual');
const reviewable = computed(() => !!link.value && (link.value.state === 'conflict' || link.value.state === 'rejected' || (link.value.state === 'active' && link.value.source !== 'manual')));

async function act(scope: string, method: 'POST' | 'PUT' | 'DELETE', url: string, body: Record<string, unknown>, success: string) {
  busy.value = true; problem.value = null; done.value = null;
  const reply = await mutate<{ link: Detail }>(`${scope}:${props.linkId}`, method, url, { ...body, revision: link.value?.revision });
  busy.value = false;
  if (reply.ok) { done.value = success; decision.value = null; deleting.value = false; emit('changed'); await load(); } else problem.value = problemText(reply);
}
const saveNote = () => act('topo-note', 'PUT', base.value, { note: note.value.trim() }, 'Nota salva.');
const resolve = () => act('topo-resolve', 'POST', `${base.value}/resolve`, { decision: decision.value, ...(decisionNote.value.trim() ? { note: decisionNote.value.trim() } : {}) }, decision.value === 'reject' ? 'Enlace rejeitado: saiu do grafo e nenhuma observação o reabre.' : 'Enlace aceito até a próxima observação.');
const remove = () => act('topo-delete', 'DELETE', base.value, {}, 'Enlace manual removido (o histórico permanece).');
</script>

<template>
  <section class="topo-card topo-link-card" aria-labelledby="topo-link-title">
    <div class="topo-card-head">
      <h2 id="topo-link-title" class="topo-card-title">Enlace selecionado</h2>
      <button class="ui-btn ui-btn-outline topo-sm" type="button" @click="emit('close')">Fechar</button>
    </div>
    <p v-if="loading" class="topo-hint" role="status">Carregando o enlace…</p>
    <p v-else-if="failure" class="notice" data-tone="err" role="alert">{{ failure }}</p>
    <template v-else-if="link">
      <div class="topo-pills">
        <LinkKind :link="link" />
        <span class="pill-role">Estado: {{ STATE_LABELS[link.state] ?? link.state }}{{ link.stale ? ' (obsoleto)' : '' }}</span>
      </div>
      <p v-if="link.stale" class="topo-hint">Obsoleto: a última observação é mais antiga que o limite de obsolescência da organização. É o SERVER quem decide isso; o enlace some do grafo com "ocultar obsoletos".</p>
      <p v-if="link.state === 'conflict'" class="notice" data-tone="warn" role="status">Há observações divergentes na mesma porta. Para encerrar o conflito, rejeite um dos enlaces; aceitar só confirma este até a próxima observação.</p>
      <dl class="topo-kv topo-kv-1">
        <div><dt>Ponta A</dt><dd><button class="topo-textbtn mono o5-data" type="button" @click="emit('select-node', link.a.node_id)">{{ link.a.name ?? link.a.node_id }}</button> · <span class="mono o5-data">{{ link.a.port }}</span></dd></div>
        <div><dt>Ponta B</dt><dd><button class="topo-textbtn mono o5-data" type="button" @click="emit('select-node', link.b.node_id)">{{ link.b.name ?? link.b.node_id }}</button> · <span class="mono o5-data">{{ link.b.port }}</span></dd></div>
        <div><dt>Origem</dt><dd>{{ sourceLabel(link.source) }}{{ link.protocol ? ` (${link.protocol.toUpperCase()})` : '' }}</dd></div>
        <div><dt>Confiança</dt><dd>{{ confidenceLabel(link.confidence) }}<span class="topo-sub"> {{ link.confidence === 'high' ? 'as duas pontas observadas pelas próprias coletas' : link.confidence === 'medium' ? 'uma ponta ou anúncio unilateral' : '' }}</span></dd></div>
        <div><dt>Observado por A</dt><dd class="mono">{{ ago(link.observed_by_a_unix_seconds, now) }}</dd></div>
        <div><dt>Observado por B</dt><dd class="mono">{{ ago(link.observed_by_b_unix_seconds, now) }}</dd></div>
        <div><dt>Primeira vez</dt><dd class="mono">{{ ago(link.first_observed_at_unix_seconds, now) }}</dd></div>
        <div><dt>Última vez</dt><dd class="mono">{{ ago(link.last_observed_at_unix_seconds, now) }}</dd></div>
        <div v-if="link.note && !isManual"><dt>Nota</dt><dd>{{ link.note }}</dd></div>
      </dl>

      <div v-if="link.observations.length" class="topo-table-wrap">
        <table class="topo-table topo-table-sm">
          <caption class="topo-caption">Últimas observações ({{ link.observations.length }})</caption>
          <thead><tr><th scope="col">Quando</th><th scope="col">Fonte</th><th scope="col">Portas</th></tr></thead>
          <tbody>
            <tr v-for="(o, i) in link.observations" :key="i">
              <td class="mono">{{ ago(o.observed_at_unix_seconds, now) }}</td><td>{{ sourceLabel(o.source) }}<span v-if="!o.complete" class="topo-sub"> (parcial)</span></td>
              <td class="mono ellipsis o5-data" :title="`${o.local_port} → ${o.remote_port}`">{{ o.local_port }} → {{ o.remote_port }}</td>
            </tr>
          </tbody>
        </table>
      </div>
      <p v-else class="topo-hint">Enlace sem observações (um enlace manual nunca é observado).</p>

      <div v-if="canManage" class="topo-admin">
        <template v-if="isManual && link.state === 'active'">
          <label class="field" for="topo-note"><span>Nota do enlace manual</span>
            <textarea id="topo-note" v-model="note" class="ui-input" rows="2" maxlength="500"></textarea></label>
          <div class="topo-actions">
            <button class="ui-btn ui-btn-outline" type="button" :disabled="busy || note.trim() === '' || note.trim() === (link.note ?? '')" @click="saveNote">Salvar nota</button>
            <button v-if="!deleting" class="ui-btn ui-btn-outline ui-btn-danger" type="button" :disabled="busy" @click="deleting = true">Apagar enlace manual…</button>
          </div>
          <div v-if="deleting" class="notice" data-tone="warn" role="group" aria-label="Confirmar a remoção">
            Remover este enlace manual? O histórico permanece.
            <div class="topo-actions"><button class="ui-btn ui-btn-outline ui-btn-danger" type="button" :disabled="busy" @click="remove">{{ busy ? 'Removendo…' : 'Confirmar remoção' }}</button><button class="ui-btn ui-btn-outline" type="button" @click="deleting = false">Cancelar</button></div>
          </div>
        </template>
        <template v-else-if="reviewable">
          <div class="topo-actions">
            <button class="ui-btn ui-btn-outline" type="button" :disabled="busy" @click="decision = 'accept'">{{ link.state === 'rejected' ? 'Reabrir (aceitar)…' : 'Aceitar…' }}</button>
            <button v-if="link.state !== 'rejected'" class="ui-btn ui-btn-outline ui-btn-danger" type="button" :disabled="busy" @click="decision = 'reject'">Rejeitar…</button>
          </div>
          <div v-if="decision" class="notice" data-tone="warn" role="group" aria-label="Confirmar a decisão">
            {{ decision === 'reject' ? 'Rejeitar tira o enlace do grafo e nenhuma observação o reabre.' : 'Aceitar confirma o enlace até a próxima observação.' }}
            <label class="field" for="topo-decision-note"><span>Nota (opcional)</span><input id="topo-decision-note" v-model="decisionNote" class="ui-input" maxlength="500"></label>
            <div class="topo-actions"><button class="ui-btn ui-btn-primary" type="button" :disabled="busy" @click="resolve">{{ busy ? 'Enviando…' : decision === 'reject' ? 'Confirmar rejeição' : 'Confirmar aceitação' }}</button><button class="ui-btn ui-btn-outline" type="button" @click="decision = null">Cancelar</button></div>
          </div>
        </template>
      </div>
      <p v-if="problem" class="notice" data-tone="err" role="alert">{{ problem }}</p>
      <p v-if="done" class="notice" data-tone="ok" role="status">{{ done }}</p>
    </template>
  </section>
</template>
