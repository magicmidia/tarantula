<script setup lang="ts">
import { computed, onBeforeUnmount, ref, useId } from 'vue';
import StatusPill from '../StatusPill.vue';
import EvidenceView from './EvidenceView.vue';
import { OUTCOMES, SEVERITIES, label, problemText, tone, type Evidence, type Failure } from '../../lib/compliance';
import { callJson, mutate, query } from '../../lib/json';

// Simulação (04-T4): roda o motor de produção sobre o rascunho ou uma revisão publicada, SEM efeito (nenhum resultado, mudança ou alerta é
// gravado). Mostra as contagens EXATAS por desfecho (dados insuficientes e erros aparecem à parte, nunca como conformes) e a lista dos
// afetados por cursor. O SERVER limita 2 simulações por organização e 1 por política; uma dura 1 hora.
type Counts = { compliant: number; violation: number; not_applicable: number; insufficient_data: number; error: number };
type Sim = {
  id: string; status: string; error_code: string | null; cancel_requested: boolean; source: string; source_revision: number; assets_in_scope: number; assets_evaluated: number; assets_errored: number;
  assets_covered_elsewhere: number; rules: { rule_id: string; counts: Counts; affected: number; kept: number; truncated: boolean }[]; parse_errors: { pointer: string; code: string }[];
  expires_at_unix_seconds: number | null;
};
type Hit = { rule_id: string; asset_id: string; hostname: string | null; outcome: string; severity: string; reason: string | null; evidence: Evidence };
const props = defineProps<{ organizationId: string; policyId: string; hasDraft: boolean; currentRevision: number | null; titles?: Record<string, string>; disabledReason?: string | null }>();

const id = useId();
const base = computed(() => `/organizations/${encodeURIComponent(props.organizationId)}/compliance/api/policies/${encodeURIComponent(props.policyId)}`);
const source = ref<string>(props.hasDraft ? 'draft' : String(props.currentRevision ?? ''));
const sim = ref<Sim | null>(null);
const failure = ref<Failure | null>(null);
const busy = ref(false);
let timer: ReturnType<typeof setTimeout> | null = null;
let gone = false;
onBeforeUnmount(() => { gone = true; if (timer) clearTimeout(timer); });

const running = computed(() => sim.value?.status === 'running');
async function start() {
  if (busy.value || !source.value) return;
  busy.value = true; failure.value = null; hits.value = []; next.value = null;
  const reply = await mutate<Sim>(`simulate:${props.policyId}`, 'POST', `${base.value}/simulate`, { source: source.value });
  busy.value = false;
  if (!reply.ok) { failure.value = reply; return; }
  sim.value = reply.data;
  poll();
}
async function poll() {
  if (gone || !sim.value) return;
  const reply = await callJson<Sim>('GET', `${base.value}/simulations/${encodeURIComponent(sim.value.id)}`);
  if (gone) return;
  if (!reply.ok) { failure.value = reply; return; } // pára de consultar: nenhum estado é presumido
  failure.value = null;
  sim.value = reply.data;
  if (reply.data.status === 'running') timer = setTimeout(poll, 2000);
  else if (reply.data.status === 'completed') await loadHits(true);
}
async function cancel() {
  if (!sim.value) return;
  const reply = await callJson<Sim>('POST', `${base.value}/simulations/${encodeURIComponent(sim.value.id)}/cancel`, {});
  if (reply.ok) { sim.value = reply.data; poll(); } else failure.value = reply;
}

const hits = ref<Hit[]>([]);
const next = ref<string | null>(null);
const hitsFailure = ref<Failure | null>(null);
const filterRule = ref('');
const filterOutcome = ref('');
async function loadHits(reset: boolean) {
  if (!sim.value) return;
  const reply = await callJson<{ data: Hit[]; nextCursor: string | null }>('GET', `${base.value}/simulations/${encodeURIComponent(sim.value.id)}/affected${query({ cursor: reset ? null : next.value, rule: filterRule.value, outcome: filterOutcome.value })}`);
  if (!reply.ok) { hitsFailure.value = reply; return; }
  hitsFailure.value = null;
  hits.value = reset ? reply.data.data : [...hits.value, ...reply.data.data];
  next.value = reply.data.nextCursor;
}
const title = (rule: string) => props.titles?.[rule] ?? rule;
const stateText = computed(() => ({ running: 'Em andamento', completed: 'Concluída', failed: 'Falhou', cancelled: 'Cancelada' }[sim.value?.status ?? ''] ?? sim.value?.status ?? ''));
</script>

<template>
  <section class="panel cmp-sim" :aria-labelledby="`${id}-t`">
    <div class="panel-head">
      <div><h3 :id="`${id}-t`" class="panel-title">Simulação</h3>
        <p class="panel-desc">Avalia as regras com o mesmo motor da produção sobre os dispositivos do escopo. Não grava resultado, alerta nem mudança e não toca em equipamento. Vale por 1 hora.</p></div>
      <div class="cmp-sim-run">
        <span class="ui-select"><select v-model="source" class="ui-input" aria-label="O que simular" :disabled="running || busy">
          <option v-if="hasDraft" value="draft">Rascunho</option>
          <option v-if="currentRevision" :value="String(currentRevision)">Revisão publicada v{{ currentRevision }}</option>
        </select></span>
        <button class="ui-btn ui-btn-primary" type="button" :disabled="busy || running || !source || !!disabledReason" @click="start">{{ busy ? 'Pedindo…' : sim ? 'Simular de novo' : 'Simular' }}</button>
      </div>
    </div>
    <p v-if="disabledReason" class="field-hint">{{ disabledReason }}</p>
    <p v-if="failure" class="notice" data-tone="err" role="alert">{{ problemText(failure) }}</p>

    <template v-if="sim">
      <div class="cmp-sim-state" role="status">
        <StatusPill :tone="sim.status === 'completed' ? 'ok' : sim.status === 'failed' ? 'err' : sim.status === 'running' ? 'acc' : 'neutral'" :label="stateText" />
        <span v-if="sim.cancel_requested && running" class="field-hint">Cancelamento pedido: pára entre lotes de 200 dispositivos.</span>
        <button v-if="running" class="ui-btn ui-btn-outline" type="button" @click="cancel">Cancelar simulação</button>
      </div>
      <p v-if="sim.status === 'failed'" class="notice" data-tone="err" role="alert">A simulação falhou{{ sim.error_code ? ` (código ${sim.error_code})` : '' }}. Se o documento não é válido por inteiro, corrija e simule de novo.</p>
      <dl class="cmp-facts">
        <div><dt>Dispositivos no escopo</dt><dd><strong>{{ sim.assets_in_scope }}</strong><span v-if="running" class="field-hint"> avaliados até agora</span></dd></div>
        <div><dt>Avaliados</dt><dd>{{ sim.assets_evaluated }}</dd></div>
        <div><dt>Com erro</dt><dd>{{ sim.assets_errored }}</dd></div>
        <div><dt>Já cobertos por outra política ativa</dt><dd>{{ sim.assets_covered_elsewhere }}</dd></div>
      </dl>
      <div v-if="sim.parse_errors.length" class="notice" data-tone="warn" role="alert">
        <p><strong>{{ sim.parse_errors.length }} regra{{ sim.parse_errors.length === 1 ? ' não foi lida' : 's não foram lidas' }} e não {{ sim.parse_errors.length === 1 ? 'foi avaliada' : 'foram avaliadas' }}:</strong></p>
        <ul><li v-for="(error, index) in sim.parse_errors" :key="index" class="mono">{{ error.pointer || '(documento)' }} — {{ error.code }}</li></ul>
      </div>
      <div v-if="sim.rules.length" class="list-card"><div class="grid-table cmp-sim-grid" role="table" aria-label="Contagens por regra">
        <div class="row row-head" role="row"><span role="columnheader">Regra</span><span role="columnheader">Conformes</span><span role="columnheader">Violações</span><span role="columnheader">Sem dados</span><span role="columnheader">Erros</span><span role="columnheader">N/A</span></div>
        <div v-for="rule in sim.rules" :key="rule.rule_id" class="row" role="row">
          <span role="cell" class="cmp-cell-main"><span class="strong">{{ title(rule.rule_id) }}</span><span class="v4-sub mono">{{ rule.rule_id }}<template v-if="rule.truncated"> · lista cortada em {{ rule.kept }} de {{ rule.affected }} (as contagens são exatas)</template></span></span>
          <span role="cell">{{ rule.counts.compliant }}</span><span role="cell" :class="{ 'cmp-bad': rule.counts.violation > 0 }">{{ rule.counts.violation }}</span>
          <span role="cell">{{ rule.counts.insufficient_data }}</span><span role="cell">{{ rule.counts.error }}</span><span role="cell">{{ rule.counts.not_applicable }}</span>
        </div>
      </div></div>

      <div v-if="sim.status === 'completed'" class="cmp-affected">
        <h4 class="cmp-sub">Dispositivos afetados <span class="field-hint">(violação, dados insuficientes ou erro)</span></h4>
        <form class="toolbar" @submit.prevent="loadHits(true)">
          <span class="ui-select"><select v-model="filterRule" class="ui-input" aria-label="Filtrar por regra" @change="loadHits(true)"><option value="">Todas as regras</option><option v-for="rule in sim.rules" :key="rule.rule_id" :value="rule.rule_id">{{ title(rule.rule_id) }}</option></select></span>
          <span class="ui-select"><select v-model="filterOutcome" class="ui-input" aria-label="Filtrar por desfecho" @change="loadHits(true)"><option value="">Todos os desfechos</option><option value="violation">Violação</option><option value="insufficient_data">Dados insuficientes</option><option value="error">Erro de avaliação</option></select></span>
        </form>
        <p v-if="hitsFailure" class="notice" data-tone="err" role="alert">{{ problemText(hitsFailure) }}</p>
        <p v-else-if="hits.length === 0" class="field-hint">Nenhum dispositivo afetado neste filtro.</p>
        <ul v-else class="cmp-hits">
          <li v-for="(hit, index) in hits" :key="`${hit.rule_id}-${hit.asset_id}-${index}`">
            <div class="cmp-hit-head"><span class="mono strong">{{ hit.hostname ?? hit.asset_id }}</span><span class="v4-sub">{{ title(hit.rule_id) }}</span>
              <StatusPill :tone="tone(OUTCOMES, hit.outcome)" :label="label(OUTCOMES, hit.outcome)" /><StatusPill :tone="tone(SEVERITIES, hit.severity)" :label="`Severidade ${label(SEVERITIES, hit.severity).toLowerCase()}`" /></div>
            <EvidenceView :evidence="hit.evidence" :reason="hit.reason" />
          </li>
        </ul>
        <button v-if="next" class="ui-btn ui-btn-outline" type="button" @click="loadHits(false)">Carregar mais</button>
      </div>
    </template>
  </section>
</template>
