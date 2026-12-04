<script setup lang="ts">
import { computed, ref } from 'vue';
import { Link, router } from '@inertiajs/vue3';
import PanelState from './PanelState.vue';
import StatusPill from '../StatusPill.vue';
import ChangeFlow from '../Compliance/ChangeFlow.vue';
import EvidenceView from '../Compliance/EvidenceView.vue';
import { formatUnix } from '../../lib/activity';
import { OUTCOMES, SEVERITIES, label, tone, type AssetComplianceRow, type ComplianceProp } from '../../lib/compliance';
import { fixSteps, MAX_STEPS } from '../../lib/changePreview';
import type { PanelState as State } from '../../lib/configView';

// Aba Conformidade do dispositivo (04-T3/T13): um resultado por (política, regra) como o SERVER o calculou. `insufficient_data` e erro aparecem
// com o próprio selo e o motivo, nunca como "conforme"; sem dado a tela diz o que falta. "Corrigir" só existe para quem tem permissão de aplicar
// segundo o SERVER e SEMPRE passa pela prévia -> confirmação (a decisão final é do SERVER).
type Row = AssetComplianceRow;
const props = defineProps<{ organizationId: string; assetId: string; hostname: string; compliance: ComplianceProp }>();

const org = computed(() => encodeURIComponent(props.organizationId));
const url = computed(() => `/organizations/${org.value}/assets/${encodeURIComponent(props.assetId)}`);
const rows = computed(() => props.compliance.data);
const counts = computed(() => {
  const out: Record<string, number> = {};
  for (const row of rows.value) out[row.outcome] = (out[row.outcome] ?? 0) + 1;
  return out;
});
const fixAll = computed(() => fixSteps(rows.value.map((row) => ({ policy_id: row.policy_id, rule_id: row.rule_id, fix: row.fix }))));
const flow = ref<{ steps: ReturnType<typeof fixSteps>['steps']; omitted: number } | null>(null);
const canApply = computed(() => props.compliance.access.apply);
const when = (s: number | null) => (s ? formatUnix(s) : '—');
function fixOne(row: Row) {
  if (!row.fix) return;
  flow.value = { steps: [{ action: row.fix.action, ...(Object.keys(row.fix.params).length ? { params: row.fix.params } : {}), rule_id: row.rule_id, policy_id: row.policy_id }], omitted: 0 };
}
const state = computed(() => props.compliance.state as State);
</script>

<template>
  <section class="panel" aria-label="Conformidade">
    <div class="panel-head">
      <div><h2 class="panel-title">Conformidade</h2><p class="panel-desc">Resultado de cada regra das políticas que cobrem este dispositivo, como o SERVER avaliou na última coleta. Falta de dado nunca vira “conforme”.</p></div>
      <div v-if="canApply && fixAll.steps.length" class="cmp-actions"><button class="ui-btn ui-btn-primary" type="button" @click="flow = { steps: fixAll.steps, omitted: fixAll.omitted }">Corrigir tudo ({{ Math.min(fixAll.steps.length, MAX_STEPS) }})</button></div>
    </div>

    <PanelState v-if="compliance.state !== 'ready'" :state="state" what="a conformidade do dispositivo" :retry-after="compliance.retryAfter" />
    <template v-else>
      <div v-if="rows.length" class="cmp-asset-sum" role="status">
        <StatusPill v-for="(n, outcome) in counts" :key="outcome" :tone="tone(OUTCOMES, String(outcome))" :label="`${label(OUTCOMES, String(outcome))}: ${n}`" />
        <span v-if="compliance.nextCursor" class="field-hint">Contagem desta página; há mais resultados.</span>
      </div>
      <p v-if="compliance.policy" class="notice">Filtrando por uma política. <Link :href="`${url}?tab=conformidade`">Ver todas</Link></p>
      <div v-if="rows.length === 0" class="state"><strong>Sem resultados de conformidade</strong><span>Nenhuma política ativa cobre este dispositivo, ou ele ainda aguarda a primeira avaliação (depende de uma coleta bem-sucedida). Nada aqui significa “conforme”.</span></div>
      <ul v-else class="cmp-results" aria-label="Resultados por regra">
        <li v-for="(row, index) in rows" :key="`${row.policy_id}-${row.rule_id}-${index}`">
          <div class="cmp-res-head">
            <span class="cmp-res-main"><Link class="strong" :href="`/organizations/${org}/compliance/policies/${encodeURIComponent(row.policy_id)}`">{{ row.policy_name }}</Link><span class="v4-sub"><span class="mono">{{ row.rule_id }}</span> · v{{ row.policy_revision }} · desde {{ when(row.since_unix_seconds) }}<template v-if="row.policy_status === 'retired'"> · política retirada</template></span></span>
            <StatusPill :tone="tone(OUTCOMES, row.outcome)" :label="label(OUTCOMES, row.outcome)" /><StatusPill :tone="tone(SEVERITIES, row.severity)" :label="`Severidade ${label(SEVERITIES, row.severity).toLowerCase()}`" />
            <button v-if="canApply && row.fix" class="ui-btn ui-btn-outline" type="button" @click="fixOne(row)">Corrigir agora<span class="sr-only"> a regra {{ row.rule_id }}</span></button>
          </div>
          <details v-if="row.outcome !== 'compliant'" class="cmp-details" :open="row.outcome === 'insufficient_data' || row.outcome === 'error' || undefined"><summary>{{ row.outcome === 'violation' ? 'Evidência' : 'Por que não há resultado' }}</summary><EvidenceView :evidence="row.evidence" :reason="row.reason" /></details>
        </li>
      </ul>
      <div v-if="compliance.nextCursor" class="panel-foot"><button class="ui-btn ui-btn-outline" type="button" @click="router.get(url, { tab: 'conformidade', cursor: compliance.nextCursor, ...(compliance.policy ? { policy: compliance.policy } : {}) }, { preserveScroll: true })">Próxima página</button></div>
      <p v-if="canApply && fixAll.omitted" class="field-hint">Só os primeiros {{ MAX_STEPS }} passos entram numa mudança; {{ fixAll.omitted }} ficaram de fora.</p>
      <p v-if="canApply && fixAll.steps.length" class="field-hint">“Corrigir tudo” cobre as violações corrigíveis <em>desta página</em>. Se o modelo do equipamento não declara ação gravável, a prévia volta bloqueada e nada é escrito.</p>
    </template>

    <ChangeFlow v-if="flow" :organization-id="organizationId" :asset-id="assetId" :hostname="hostname" :steps="flow.steps" :omitted="flow.omitted" :can-cancel="true" :can-resolve="compliance.access.manage" @close="flow = null; router.reload()" />
  </section>
</template>
