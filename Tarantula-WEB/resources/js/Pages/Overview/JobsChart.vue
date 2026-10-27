<script setup lang="ts">
import { router } from '@inertiajs/vue3';
import { computed } from 'vue';
import OverviewCard from '../../Components/OverviewCard.vue';
import { bucketTotal, hourlyBuckets, jobsWindow, type Operational } from '../../lib/operations';

// Coletas nas últimas 24 h (cartão "Backups nas últimas 24 h" do mockup), com os pedidos que o SERVER aceitou: uma barra por
// hora de aceite, empilhada pelo estado de cada trabalho. Nenhum número vem de outro lugar; o teto de leitura é declarado.
const props = defineProps<{ operational: Operational | null; scopeKind: 'organization' | 'all' | 'none'; nowSeconds: number }>();

const jobs = computed(() => (props.operational?.jobs?.state === 'ready' ? props.operational.jobs : null));
const summary = computed(() => (jobs.value ? jobsWindow(jobs.value.items, props.nowSeconds) : null));
const buckets = computed(() => (jobs.value ? hourlyBuckets(jobs.value.items, props.nowSeconds) : []));
const peak = computed(() => Math.max(1, ...buckets.value.map(bucketTotal)));
const pct = (n: number) => `${(n / peak.value) * 100}%`;
const hour = (seconds: number) => new Date(seconds * 1000).toLocaleTimeString('pt-BR', { hour: '2-digit', minute: '2-digit' });

const SERIES = [
  { key: 'completed', label: 'Concluídos', color: 'var(--pri)' },
  { key: 'open', label: 'Em andamento', color: 'var(--info)' },
  { key: 'uncertain', label: 'Incertos', color: 'var(--warn)' },
  { key: 'failed', label: 'Falhas', color: 'var(--err)' },
  { key: 'cancelled', label: 'Cancelados', color: 'var(--web)' },
] as const;
const legend = computed(() => SERIES.map((series) => ({ ...series, total: buckets.value.reduce((sum, bucket) => sum + bucket[series.key], 0) })).filter((series) => series.total > 0));
const tip = (bucket: (typeof buckets.value)[number]) => `${hour(bucket.start)}: ${SERIES.filter((series) => bucket[series.key] > 0).map((series) => `${bucket[series.key]} ${series.label.toLowerCase()}`).join(', ') || 'nenhum trabalho'}`;
const done = computed(() => (summary.value && summary.value.jobs > 0 ? Math.round((summary.value.counts.completed / summary.value.jobs) * 100) : null));
</script>

<template>
  <OverviewCard title="Coletas nas últimas 24 h">
    <div v-if="scopeKind !== 'organization'" class="ov-empty"><span>Escolha uma organização na barra superior: as coletas são lidas por organização.</span></div>
    <div v-else-if="operational?.state === 'not_loaded'" class="ov-empty"><span>Não carregado. Para o administrador global cada leitura sem vínculo fica registrada na auditoria; use “Carregar dados detalhados” no alto da página.</span></div>
    <div v-else-if="operational?.jobs?.state === 'forbidden'" class="ov-empty"><strong>Sem permissão para ver as coletas</strong><span>Sua conta não tem vínculo ativo com esta organização.</span></div>
    <div v-else-if="!jobs" class="ov-empty" role="alert">
      <strong>Não foi possível consultar as coletas</strong><span>O SERVER não respondeu. Nenhum número é exibido sem a confirmação dele.</span>
      <button class="ui-btn ui-btn-outline" type="button" @click="router.reload()">Tentar novamente</button>
    </div>
    <div v-else-if="!summary || summary.requests === 0" class="ov-empty"><span>Nenhuma coleta foi pedida nas últimas 24 horas.</span></div>
    <template v-else>
      <p class="ov-footnote v4-chart-sum">
        <strong>{{ summary.requests }} {{ summary.requests === 1 ? 'pedido' : 'pedidos' }}</strong> · {{ summary.jobs }} {{ summary.jobs === 1 ? 'trabalho' : 'trabalhos' }}<template v-if="done !== null"> · {{ done }}% concluídos</template>
      </p>
      <ul class="v4-legend" aria-label="Legenda das barras">
        <li v-for="series in legend" :key="series.key"><i class="v4-swatch" :style="{ background: series.color }" aria-hidden="true"></i>{{ series.label }} <span class="mono">{{ series.total }}</span></li>
      </ul>
      <div class="v4-bars" role="img" :aria-label="`Trabalhos de coleta por hora nas últimas 24 horas: ${summary.jobs} no total. Os valores de cada hora estão na tabela a seguir.`">
        <div v-for="bucket in buckets" :key="bucket.start" class="v4-bar" :title="tip(bucket)">
          <template v-for="series in SERIES" :key="series.key"><i v-if="bucket[series.key] > 0" :style="{ height: pct(bucket[series.key]), background: series.color }"></i></template>
        </div>
      </div>
      <div class="v4-ticks" aria-hidden="true"><span>{{ hour(buckets[0].start) }}</span><span>{{ hour(buckets[8].start) }}</span><span>{{ hour(buckets[16].start) }}</span><span>agora</span></div>
      <table class="sr-only">
        <caption>Trabalhos de coleta por hora, das últimas 24 horas</caption>
        <thead><tr><th scope="col">Hora</th><th v-for="series in SERIES" :key="series.key" scope="col">{{ series.label }}</th></tr></thead>
        <tbody><tr v-for="bucket in buckets" :key="bucket.start"><th scope="row">{{ hour(bucket.start) }}</th><td v-for="series in SERIES" :key="series.key">{{ bucket[series.key] }}</td></tr></tbody>
      </table>
      <p class="ov-footnote">Hora em que o SERVER aceitou o pedido; cada trabalho entra no estado em que está agora.<template v-if="jobs.truncated"> Leitura limitada aos 300 pedidos mais recentes: pode haver mais dentro da janela.</template></p>
    </template>
  </OverviewCard>
</template>
