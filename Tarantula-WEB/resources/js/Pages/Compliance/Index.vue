<script setup lang="ts">
import { computed, ref, watch } from 'vue';
import { Link, router } from '@inertiajs/vue3';
import AppLayout from '../../Components/AppLayout.vue';
import PolicyDetail from '../../Components/Compliance/PolicyDetail.vue';
import PolicyWizard from '../../Components/Compliance/PolicyWizard.vue';
import { MODES, ago, percentText, percentTone, sideCounts, type Counts } from '../../lib/compliance';
import { useNavigating } from '../../lib/navigating';

// Padrões e conformidade (04-T13): tela única mestre-detalhe como no mockup (lista de políticas à esquerda, política escolhida à direita, URL
// `?policy={id}&tab=`). A WEB não calcula percentual nem decide capacidade: `insufficient_data` e erros aparecem ao lado do percentual, nunca
// somados a "conformes", e sem decisão o percentual é "—" (nunca um zero fictício). Trocar de política é uma recarga parcial só do detalhe.
type Item = { id: string; name: string; status: string; mode: string; rule_count: number; current_revision: number | null; has_draft: boolean; created_at_unix_seconds: number | null; updated_at_unix_seconds: number | null };
type Summary = { totals: Counts; by_severity: Record<string, Counts>; by_policy: (Counts & { policy_id: string; name: string })[]; trend: (Counts & { day: string })[] | null };
const props = defineProps<{
  user: { id: string; username: string; display_name: string; is_global_administrator: boolean } | null; organizationId: string; state: string;
  policies: { state: string; data: Item[]; nextCursor: string | null; retryAfter: number | null }; summary: { state: string; data: Summary | null };
  automatic: { state: string; completed: number; total: number; failed?: number; capped?: boolean };
  access: { manage: boolean; apply: boolean }; filters: { status: string; mode: string | null; q: string }; success?: string | null;
  selected: string | null; tab: string; detail: Record<string, unknown> | null;
}>();

const loading = useNavigating();
const org = computed(() => encodeURIComponent(props.organizationId));
const base = computed(() => `/organizations/${org.value}/compliance`);
const search = ref(props.filters.q);
watch(() => props.filters.q, (value) => { search.value = value; });
function visit(extra: Record<string, string | null>) {
  const query: Record<string, string> = {};
  const merged = { status: props.filters.status, mode: props.filters.mode, q: props.filters.q, ...extra };
  for (const [key, value] of Object.entries(merged)) if (value && !(key === 'status' && value === 'active')) query[key] = value;
  router.get(base.value, query, { preserveScroll: true, replace: true });
}
const stats = computed(() => props.summary.data);
const byPolicy = computed(() => new Map((stats.value?.by_policy ?? []).map((row) => [row.policy_id, row])));
const onlyViolations = ref(false);
const shown = computed(() => props.policies.data.filter((policy) => !onlyViolations.value || (byPolicy.value.get(policy.id)?.violation ?? 0) > 0));
const critical = computed(() => stats.value?.by_severity.critical?.violation ?? 0);

// "Políticas ativas · N regras": da própria lista (só quando ela é a das ativas). "▲ x em 7 d": diferença entre dois percentuais que o SERVER entregou.
const activeCount = computed(() => (props.filters.status === 'active' ? props.policies.data.length : null));
const ruleCount = computed(() => props.policies.data.reduce((sum, policy) => sum + policy.rule_count, 0));
const delta = computed(() => {
  const trend = stats.value?.trend ?? [];
  const last = trend.at(-1)?.percent_compliant;
  const before = trend.at(-8)?.percent_compliant;
  return trend.length >= 8 && last != null && before != null ? Math.round((last - before) * 10) / 10 : null;
});
const subtitle = computed(() => {
  const count = props.policies.data.length;
  const text = `${count}${props.policies.nextCursor ? '+' : ''} política${count === 1 && !props.policies.nextCursor ? '' : 's'}`;
  return stats.value ? `${text} · ${percentText(stats.value.totals)} de aderência geral` : text;
});
const nextHref = computed(() => {
  const params = new URLSearchParams({ ...(props.filters.status !== 'active' ? { status: props.filters.status } : {}), ...(props.filters.mode ? { mode: props.filters.mode } : {}), ...(props.filters.q ? { q: props.filters.q } : {}), list_cursor: props.policies.nextCursor ?? '' });
  return `${base.value}?${params.toString()}`;
});
const pick = (id: string) => `${base.value}?${new URLSearchParams({ policy: id }).toString()}`;
const short = (mode: string) => (mode === 'fix_automatically' ? 'Auto' : MODES[mode as keyof typeof MODES]?.short ?? mode);

const wizard = ref(false);
function closeWizard(savedId: string | null) {
  wizard.value = false;
  if (savedId) router.get(base.value, { policy: savedId }, { preserveScroll: true });
}
// O detalhe chega como um objeto `{ state, policy, summary, results, exceptions, revisions, filters }` e vira as propriedades do componente.
// eslint-disable-next-line @typescript-eslint/no-explicit-any
const detailProps = computed(() => (props.detail ?? {}) as any);
</script>

<template>
  <AppLayout title="Padrões e conformidade" :subtitle="subtitle" :user="user" :server-state="state === 'unavailable' ? 'unavailable' : 'ready'">
    <div class="screen" data-screen-label="Padrões / conformidade">
      <div v-if="state === 'forbidden'" class="panel"><div class="state"><strong>Sem permissão para ver as políticas</strong><span>O SERVER não permitiu a leitura de políticas e conformidade para a sua conta nesta organização.</span></div></div>
      <div v-else-if="state !== 'ready'" class="panel"><div class="state state-error" role="alert">
        <strong>Não foi possível consultar as políticas</strong>
        <span>{{ state === 'busy' ? 'O SERVER está ocupado.' : 'O SERVER não respondeu como esperado.' }} Nenhuma lista é exibida sem a confirmação dele e nada foi alterado.</span>
        <button class="ui-btn ui-btn-outline" type="button" @click="router.reload()">Tentar novamente</button></div></div>

      <template v-else>
        <div class="cmp-kpis" aria-label="Resumo da conformidade">
          <div class="cmp-kpi"><div class="cmp-kpi-l">Aderência geral</div>
            <div class="cmp-kpi-v">{{ stats ? percentText(stats.totals) : '—' }}<span v-if="delta !== null" class="cmp-kpi-d" :data-tone="delta >= 0 ? 'ok' : 'err'"> {{ delta >= 0 ? '▲' : '▼' }} {{ Math.abs(delta).toFixed(1).replace('.', ',') }} em 7 d</span></div>
            <div v-if="stats && stats.totals.insufficient_data > 0" class="cmp-kpi-s">{{ stats.totals.insufficient_data }} sem dados suficientes, à parte do percentual</div>
            <div v-else-if="!stats" class="cmp-kpi-s">Resumo indisponível agora</div></div>
          <div class="cmp-kpi"><div class="cmp-kpi-l">Políticas ativas</div><div class="cmp-kpi-v">{{ activeCount ?? '—' }}<span class="cmp-kpi-d"> · {{ activeCount === null ? 'filtro de retiradas' : `${ruleCount} regra${ruleCount === 1 ? '' : 's'}` }}</span></div></div>
          <div class="cmp-kpi"><div class="cmp-kpi-l">Violações abertas</div><div class="cmp-kpi-v" :data-tone="stats && stats.totals.violation > 0 ? 'warn' : undefined">{{ stats ? stats.totals.violation : '—' }}<span v-if="stats" class="cmp-kpi-d"> · {{ critical }} crítica{{ critical === 1 ? '' : 's' }}</span></div></div>
          <div class="cmp-kpi"><div class="cmp-kpi-l">Correções automáticas (7 d)</div>
            <div class="cmp-kpi-v">{{ automatic.state === 'ready' ? automatic.completed : '—' }}<span v-if="automatic.state === 'ready'" class="cmp-kpi-d"> · de {{ automatic.total }}{{ automatic.capped ? '+' : '' }} automática{{ automatic.total === 1 ? '' : 's' }}</span></div>
            <div class="cmp-kpi-s">{{ automatic.state === 'ready' ? 'Desligada por padrão: exige adesão da organização e da regra.' : 'Não foi possível ler as mudanças automáticas.' }}</div></div>
        </div>

        <p v-if="success" class="notice" data-tone="ok" role="status">{{ success }}</p>

        <div class="cmp-master">
          <div class="cmp-side">
            <form class="cmp-search-row" role="search" @submit.prevent="visit({ q: search.trim() || null })">
              <label class="cmp-search"><svg width="14" height="14" viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="1.75" stroke-linecap="round" aria-hidden="true"><circle cx="11" cy="11" r="7" /><path d="M20 20l-3.5-3.5" /></svg><span class="sr-only">Buscar política pelo nome</span><input v-model="search" type="search" maxlength="80" placeholder="Buscar política…"></label>
              <button v-if="access.manage" class="cmp-new" type="button" @click="wizard = true">+ Nova</button>
              <button class="sr-only" type="submit">Buscar</button>
            </form>
            <div class="cmp-chips" role="group" aria-label="Filtro">
              <button class="chip" type="button" :aria-pressed="filters.status === 'active' && !onlyViolations" @click="onlyViolations = false; visit({ status: 'active' })">Todas</button>
              <button class="chip" type="button" :aria-pressed="onlyViolations" @click="onlyViolations = !onlyViolations">Com violações</button>
              <button class="chip" type="button" :aria-pressed="filters.status === 'retired'" @click="visit({ status: 'retired' })">Retiradas</button>
            </div>
            <div class="cmp-cards" :aria-busy="loading">
              <p v-if="shown.length === 0" class="notice" role="status">{{ filters.q || onlyViolations || filters.status === 'retired' ? 'Nenhuma política neste filtro.' : access.manage ? 'Nenhuma política nesta organização. Crie a primeira com “+ Nova”.' : 'Nenhuma política nesta organização.' }}</p>
              <Link v-for="policy in shown" :key="policy.id" class="cmp-card" :data-selected="selected === policy.id || undefined" :aria-current="selected === policy.id ? 'true' : undefined" :href="pick(policy.id)" :only="['selected', 'tab', 'detail']" preserve-scroll preserve-state replace>
                <span class="cmp-card-top"><span class="cmp-card-name">{{ policy.name }}</span><span class="cmp-mode-pill" :data-mode="policy.status === 'retired' ? 'retired' : policy.mode">{{ policy.status === 'retired' ? 'Retirada' : short(policy.mode) }}</span></span>
                <span class="cmp-card-meta">{{ policy.rule_count }} regra{{ policy.rule_count === 1 ? '' : 's' }} · <span class="mono">{{ policy.current_revision ? `v${policy.current_revision}` : 'não publicada' }}</span><template v-if="policy.has_draft"> · rascunho</template></span>
                <template v-if="byPolicy.get(policy.id)">
                  <span class="cmp-bar"><span class="cmp-bar-track"><span class="cmp-bar-fill" :data-tone="percentTone(byPolicy.get(policy.id)!)" :style="{ width: `${byPolicy.get(policy.id)!.percent_compliant ?? 0}%` }"></span></span><span class="mono cmp-pct">{{ percentText(byPolicy.get(policy.id)!) }}</span></span>
                  <span class="cmp-card-meta">{{ sideCounts(byPolicy.get(policy.id)!) }}</span>
                </template>
                <span v-else class="cmp-card-meta">{{ policy.current_revision ? 'Sem resultados ainda: aguardando a primeira avaliação.' : 'Ainda não publicada: não é avaliada.' }} · {{ ago(policy.updated_at_unix_seconds) }}</span>
              </Link>
              <Link v-if="policies.nextCursor" class="ui-btn ui-btn-outline" :href="nextHref" preserve-scroll>Mais políticas</Link>
            </div>
            <p><Link class="cmp-back" :href="`${base}/changes`">Mudanças em equipamento →</Link></p>
          </div>

          <div class="cmp-main">
            <PolicyDetail v-if="detail && selected" :key="selected" :organization-id="organizationId" :tab="tab" v-bind="detailProps" :access="access" />
            <div v-else class="panel"><div class="state"><strong>Nenhuma política escolhida</strong><span>Escolha uma política na lista{{ access.manage ? ' ou crie a primeira com “+ Nova”' : '' }}.</span></div></div>
          </div>
        </div>
      </template>
    </div>
    <PolicyWizard v-if="wizard" :organization-id="organizationId" :policy="null" @close="closeWizard" />
  </AppLayout>
</template>
