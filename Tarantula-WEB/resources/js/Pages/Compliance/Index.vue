<script setup lang="ts">
import { computed, ref, watch } from 'vue';
import { Link, router } from '@inertiajs/vue3';
import AppLayout from '../../Components/AppLayout.vue';
import StatusPill from '../../Components/StatusPill.vue';
import PolicyWizard from '../../Components/Compliance/PolicyWizard.vue';
import { MODES, ago, label, percentText, percentTone, sideCounts, tone, type Counts } from '../../lib/compliance';
import { useNavigating } from '../../lib/navigating';

// Conformidade (04-T13): lista de políticas com o resumo do SERVER. A WEB não calcula percentual nem decide capacidade: `insufficient_data` e
// erros aparecem ao lado do percentual, nunca somados a "conformes", e sem decisão o percentual é "—" (nunca um zero fictício).
type Item = { id: string; name: string; status: string; mode: string; rule_count: number; current_revision: number | null; has_draft: boolean; created_at_unix_seconds: number | null; updated_at_unix_seconds: number | null };
type Summary = { totals: Counts; by_severity: Record<string, Counts>; by_policy: (Counts & { policy_id: string; name: string })[]; by_site: (Counts & { site_id: string | null })[] };
const props = defineProps<{
  user: { id: string; username: string; display_name: string; is_global_administrator: boolean } | null; organizationId: string; state: string;
  policies: { state: string; data: Item[]; nextCursor: string | null; retryAfter: number | null }; summary: { state: string; data: Summary | null };
  access: { manage: boolean; apply: boolean }; filters: { status: string; mode: string | null; q: string }; success?: string | null;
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
const wizard = ref(false);
function closeWizard(savedId: string | null) {
  wizard.value = false;
  if (savedId) router.visit(`${base.value}/policies/${encodeURIComponent(savedId)}`);
}
const nextHref = computed(() => {
  const params = new URLSearchParams({ ...(props.filters.status !== 'active' ? { status: props.filters.status } : {}), ...(props.filters.mode ? { mode: props.filters.mode } : {}), ...(props.filters.q ? { q: props.filters.q } : {}), cursor: props.policies.nextCursor ?? '' });
  return `${base.value}?${params.toString()}`;
});
// Subtítulo como no mockup ("6 políticas · 86% de aderência geral"), só com o que o SERVER devolveu: sem resumo, só a contagem da página.
const subtitle = computed(() => {
  const count = props.policies.data.length;
  const text = `${count}${props.policies.nextCursor ? '+' : ''} política${count === 1 && !props.policies.nextCursor ? '' : 's'}`;
  return stats.value ? `${text} · ${percentText(stats.value.totals)} de aderência geral` : text;
});
const critical = computed(() => stats.value?.by_severity.critical?.violation ?? 0);
</script>

<template>
  <AppLayout title="Padrões e conformidade" :subtitle="subtitle" :user="user" :server-state="state === 'unavailable' ? 'unavailable' : 'ready'">
    <div class="screen" data-screen-label="Conformidade">
      <div v-if="state === 'forbidden'" class="panel"><div class="state"><strong>Sem permissão para ver as políticas</strong><span>O SERVER não permitiu a leitura de políticas e conformidade para a sua conta nesta organização.</span></div></div>
      <div v-else-if="state !== 'ready'" class="panel"><div class="state state-error" role="alert">
        <strong>Não foi possível consultar as políticas</strong>
        <span>{{ state === 'busy' ? 'O SERVER está ocupado.' : 'O SERVER não respondeu como esperado.' }} Nenhuma lista é exibida sem a confirmação dele e nada foi alterado.</span>
        <button class="ui-btn ui-btn-outline" type="button" @click="router.reload()">Tentar novamente</button></div></div>

      <template v-else>
        <div v-if="summary.state === 'ready' && stats" class="cmp-kpis" aria-label="Resumo da conformidade">
          <div class="cmp-kpi"><div class="cmp-kpi-l">Aderência geral</div><div class="cmp-kpi-v" :data-tone="percentTone(stats.totals)">{{ percentText(stats.totals) }}</div><div class="cmp-kpi-s">{{ stats.totals.percent_compliant === null ? 'Nenhuma regra decidida ainda' : 'conformes ÷ (conformes + violações)' }}</div></div>
          <div class="cmp-kpi"><div class="cmp-kpi-l">Políticas avaliadas</div><div class="cmp-kpi-v">{{ stats.by_policy.length }}</div><div class="cmp-kpi-s">com resultado de ativas</div></div>
          <div class="cmp-kpi"><div class="cmp-kpi-l">Violações abertas</div><div class="cmp-kpi-v" :data-tone="stats.totals.violation > 0 ? 'warn' : undefined">{{ stats.totals.violation }}</div><div class="cmp-kpi-s">{{ critical }} crítica{{ critical === 1 ? '' : 's' }}</div></div>
          <div class="cmp-kpi"><div class="cmp-kpi-l">Sem dados suficientes</div><div class="cmp-kpi-v" :data-tone="stats.totals.insufficient_data > 0 ? 'warn' : undefined">{{ stats.totals.insufficient_data }}</div><div class="cmp-kpi-s">à parte do percentual · {{ stats.totals.error }} com erro</div></div>
        </div>
        <p v-else class="notice" data-tone="warn" role="alert">O resumo da conformidade não está disponível agora; os números abaixo ficam em “—” em vez de zero. As políticas continuam listadas.</p>

        <p v-if="success" class="notice" data-tone="ok" role="status">{{ success }}</p>

        <div class="v4-head">
          <form class="toolbar cmp-toolbar" role="search" @submit.prevent="visit({ q: search.trim() || null })">
            <label class="search"><svg width="16" height="16" viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="1.75" stroke-linecap="round" aria-hidden="true"><circle cx="11" cy="11" r="7" /><path d="M20 20l-3.5-3.5" /></svg><span class="sr-only">Buscar política pelo nome</span><input v-model="search" type="search" maxlength="80" placeholder="Buscar política…"></label>
            <span class="ui-select v4-type-filter"><select class="ui-input" aria-label="Filtrar por modo" :value="filters.mode ?? ''" @change="visit({ mode: ($event.target as HTMLSelectElement).value || null })"><option value="">Todos os modos</option><option v-for="(mode, key) in MODES" :key="key" :value="key">{{ mode.label }}</option></select></span>
            <div class="chips" role="group" aria-label="Situação"><button class="chip" type="button" :aria-pressed="filters.status === 'active'" @click="visit({ status: 'active' })">Ativas</button><button class="chip" type="button" :aria-pressed="filters.status === 'retired'" @click="visit({ status: 'retired' })">Retiradas</button></div>
            <button class="sr-only" type="submit">Buscar</button>
          </form>
          <div class="cmp-head-actions">
            <Link class="ui-btn ui-btn-outline" :href="`${base}/changes`">Mudanças</Link>
            <button v-if="access.manage" class="ui-btn ui-btn-primary" type="button" @click="wizard = true"><svg width="14" height="14" viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="2.5" stroke-linecap="round" aria-hidden="true"><path d="M12 5v14M5 12h14" /></svg>Nova política</button>
          </div>
        </div>

        <div class="cmp-cards" :aria-busy="loading">
          <div v-if="policies.data.length === 0" class="panel"><div class="state">
            <strong>{{ filters.q || filters.mode || filters.status === 'retired' ? 'Nenhuma política neste filtro' : 'Nenhuma política nesta organização' }}</strong>
            <span>{{ filters.q || filters.mode || filters.status === 'retired' ? 'Ajuste a busca ou os filtros.' : access.manage ? 'Crie a primeira com “Nova política”: defina as regras, escolha o escopo e simule antes de publicar.' : 'Peça a um administrador da organização para criar políticas.' }}</span></div></div>
          <Link v-for="policy in policies.data" :key="policy.id" class="cmp-card" :href="`${base}/policies/${encodeURIComponent(policy.id)}`">
            <span class="cmp-card-top"><span class="cmp-card-name">{{ policy.name }}</span><StatusPill :tone="policy.status === 'retired' ? 'neutral' : tone(MODES, policy.mode)" :label="policy.status === 'retired' ? 'Retirada' : label(MODES, policy.mode)" /></span>
            <span class="cmp-card-meta">{{ policy.rule_count }} regra{{ policy.rule_count === 1 ? '' : 's' }} · <span class="mono">{{ policy.current_revision ? `v${policy.current_revision}` : 'sem versão publicada' }}</span><template v-if="policy.has_draft"> · rascunho em edição</template> · atualizada {{ ago(policy.updated_at_unix_seconds) }}</span>
            <template v-if="byPolicy.get(policy.id)">
              <span class="cmp-bar"><span class="cmp-bar-track"><span class="cmp-bar-fill" :data-tone="percentTone(byPolicy.get(policy.id)!)" :style="{ width: `${byPolicy.get(policy.id)!.percent_compliant ?? 0}%` }"></span></span><span class="mono cmp-pct">{{ percentText(byPolicy.get(policy.id)!) }}</span></span>
              <span class="cmp-card-meta">{{ sideCounts(byPolicy.get(policy.id)!) }}</span>
            </template>
            <span v-else class="cmp-card-meta">{{ policy.current_revision ? 'Sem resultados ainda: aguardando a primeira avaliação.' : 'Ainda não publicada: não é avaliada.' }}</span>
          </Link>
        </div>
        <div v-if="policies.nextCursor" class="panel-foot"><Link class="ui-btn ui-btn-outline" :href="nextHref" preserve-scroll>Próxima página</Link></div>

        <section v-if="stats && stats.by_site.length" class="panel" aria-labelledby="cmp-sites">
          <h2 id="cmp-sites" class="panel-title">Conformidade por site</h2>
          <ul class="cmp-sites"><li v-for="row in stats.by_site" :key="row.site_id ?? 'sem'"><span class="strong">{{ row.site_id ? `Site ${row.site_id}` : 'Sem site' }}</span><span class="cmp-bar"><span class="cmp-bar-track"><span class="cmp-bar-fill" :data-tone="percentTone(row)" :style="{ width: `${row.percent_compliant ?? 0}%` }"></span></span><span class="mono cmp-pct">{{ percentText(row) }}</span></span><span class="v4-sub">{{ sideCounts(row) }}</span></li></ul>
        </section>
      </template>
    </div>
    <PolicyWizard v-if="wizard" :organization-id="organizationId" :policy="null" @close="closeWizard" />
  </AppLayout>
</template>
