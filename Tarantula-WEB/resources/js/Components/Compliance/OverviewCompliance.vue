<script setup lang="ts">
import { computed, onMounted, ref } from 'vue';
import { Link } from '@inertiajs/vue3';
import OverviewCard from '../OverviewCard.vue';
import StatusPill from '../StatusPill.vue';
import { OUTCOMES, ago, label, percentText, percentTone, sideCounts, tone, type Counts } from '../../lib/compliance';
import { callJson } from '../../lib/json';

// Cartões "Conformidade por site" e "Divergências recentes" da Visão geral (mockup), com dados reais do SERVER. Sem organização escolhida ou sem
// dado: estado explícito, nunca um zero fictício; falha de leitura é dita (nunca vira "sem divergências").
type Site = Counts & { site_id: string | null; name: string };
type Change = { id: number; asset_id: string; hostname: string | null; policy_name: string; rule_id: string; from_outcome: string | null; to_outcome: string; severity: string; at_unix_seconds: number };
const props = defineProps<{ kind: 'sites' | 'changes'; organizationId: string | null }>();

const state = ref<'idle' | 'loading' | 'ready' | 'error'>('idle');
const sites = ref<Site[]>([]);
const changes = ref<Change[]>([]);
const org = computed(() => encodeURIComponent(props.organizationId ?? ''));

onMounted(async () => {
  if (!props.organizationId) return;
  state.value = 'loading';
  const part = props.kind === 'sites' ? 'summary' : 'changes';
  const reply = await callJson<{ sites?: Site[]; changes?: Change[] }>('GET', `/organizations/${org.value}/compliance/api/overview?part=${part}`);
  if (!reply.ok) { state.value = 'error'; return; }
  sites.value = reply.data.sites ?? [];
  changes.value = reply.data.changes ?? [];
  state.value = 'ready';
});
const title = computed(() => (props.kind === 'sites' ? 'Conformidade por site' : 'Divergências recentes'));
const link = computed(() => `/organizations/${org.value}/compliance`);
</script>

<template>
  <OverviewCard :title="title" :flush="kind === 'changes'">
    <template #aside><Link v-if="organizationId" class="ov-aside" :href="link">{{ kind === 'sites' ? 'Políticas' : 'Conformidade' }}</Link></template>
    <p v-if="!organizationId" class="ov-empty"><span>Escolha uma organização na barra superior para ver a conformidade.</span></p>
    <p v-else-if="state === 'loading' || state === 'idle'" class="ov-empty" role="status"><span>Carregando…</span></p>
    <p v-else-if="state === 'error'" class="ov-empty" role="alert"><strong>Não foi possível consultar a conformidade</strong><span>O SERVER não respondeu como esperado. Nada é exibido sem a confirmação dele.</span></p>
    <template v-else-if="kind === 'sites'">
      <p v-if="sites.length === 0" class="ov-empty"><span>Nenhuma política avaliou dispositivos ainda: sem resultados de conformidade.</span></p>
      <ul v-else class="cmp-sites" aria-label="Conformidade por site">
        <li v-for="row in sites" :key="row.site_id ?? 'sem-site'"><span class="strong">{{ row.name }}</span>
          <span class="cmp-bar"><span class="cmp-bar-track"><span class="cmp-bar-fill" :data-tone="percentTone(row)" :style="{ width: `${row.percent_compliant ?? 0}%` }"></span></span><span class="mono cmp-pct">{{ percentText(row) }}</span></span>
          <span class="v4-sub">{{ sideCounts(row) }}</span></li>
      </ul>
    </template>
    <template v-else>
      <p v-if="changes.length === 0" class="ov-empty"><span>Nenhuma divergência registrada.</span></p>
      <ul v-else class="cmp-results" aria-label="Divergências recentes">
        <li v-for="change in changes" :key="change.id"><div class="cmp-res-head">
          <span class="cmp-res-main"><Link class="mono strong" :href="`/organizations/${org}/assets/${encodeURIComponent(change.asset_id)}?tab=conformidade`">{{ change.hostname ?? change.asset_id }}</Link><span class="v4-sub">{{ change.policy_name }} · <span class="mono">{{ change.rule_id }}</span> · {{ ago(change.at_unix_seconds) }}</span></span>
          <StatusPill :tone="tone(OUTCOMES, change.to_outcome)" :label="change.to_outcome === 'removed' ? 'Regra removida' : label(OUTCOMES, change.to_outcome)" />
        </div></li>
      </ul>
    </template>
  </OverviewCard>
</template>
