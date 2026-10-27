<script setup lang="ts">
import { Link, router } from '@inertiajs/vue3';
import { computed } from 'vue';
import AppLayout from '../../Components/AppLayout.vue';
import HealthDonut, { type HealthRow } from '../../Components/HealthDonut.vue';
import OrganizationsPanel from '../../Components/OrganizationsPanel.vue';
import OverviewCard from '../../Components/OverviewCard.vue';
import StatusPill from '../../Components/StatusPill.vue';
import { formatUnix, outcomeLabel, type AuditEvent } from '../../lib/activity';
import { ASSET_ADMIN_STATUS, ASSET_OBSERVED_STATUS } from '../../lib/labels';
import { useNavigating } from '../../lib/navigating';
import { jobsWindow, type CollectionCounts, type Operational } from '../../lib/operations';
import AgentsCard from './AgentsCard.vue';
import AttentionCard from './AttentionCard.vue';
import JobsChart from './JobsChart.vue';

type User = { id: string; username: string; display_name: string; is_global_administrator: boolean };
type Organization = { id: string; name: string; status: 'active' | 'suspended'; revision: number };
type Summary = {
  total: number;
  by_status: Record<string, number>;
  by_observed_status: Record<string, number>;
  by_vendor: { top: { vendor: string; count: number }[]; other_count: number; unspecified_count: number };
};
type Scope =
  | { kind: 'none' }
  | { kind: 'organization'; organization: { id: string; name: string } }
  | { kind: 'all'; listed: number; included: number; failed: number; truncated: boolean };

const props = defineProps<{
  user: User | null; serverState: 'ready' | 'unavailable'; generatedAt: string;
  scope: Scope | null; summary: Summary | null; problem: 'unavailable' | 'forbidden' | 'not_found' | null;
  organizations: Organization[]; nextCursor?: string | null; success?: string | null;
  activity?: { state: 'ready' | 'forbidden' | 'unavailable' | 'not_loaded'; events: AuditEvent[]; href: string } | null;
  operational?: Operational | null;
}>();

const loading = useNavigating();
const nowSeconds = computed(() => Math.floor(new Date(props.generatedAt).getTime() / 1000));
const scopeKind = computed<'organization' | 'all' | 'none'>(() => (props.scope?.kind === 'organization' || props.scope?.kind === 'all' ? props.scope.kind : 'none'));

// KPI "Jobs nas últimas 24 h" (03-T21): os trabalhos dos pedidos de coleta aceitos na janela, como o SERVER os conta.
const jobsKpi = computed((): { value: number | null; total: number; counts: CollectionCounts | null; note: string } => {
  const op = props.operational;
  const none = (note: string) => ({ value: null, total: 0, counts: null, note });
  if (scopeKind.value !== 'organization') return none('escolha uma organização');
  if (!op || op.state === 'not_loaded') return none('carregue os dados detalhados');
  if (op.jobs?.state === 'forbidden') return none('sem permissão para ver as coletas');
  if (op.jobs?.state !== 'ready') return none('SERVER não respondeu');
  const { requests, counts, jobs } = jobsWindow(op.jobs.items, nowSeconds.value);
  return { value: counts.completed, total: jobs, counts, note: jobs === 0 ? 'nenhuma coleta pedida' : `${requests} ${requests === 1 ? 'pedido' : 'pedidos'}${op.jobs.truncated ? ' ou mais' : ''}` };
});
const updatedAt = computed(() => new Date(props.generatedAt).toLocaleTimeString('pt-BR', { hour: '2-digit', minute: '2-digit' }));
const organizationScope = computed(() => (props.scope?.kind === 'organization' ? props.scope.organization : null));
const allScope = computed(() => (props.scope?.kind === 'all' ? props.scope : null));
const devicesHref = computed(() => (organizationScope.value ? `/organizations/${encodeURIComponent(organizationScope.value.id)}/assets` : null));

// Texto de escopo: sempre diz de onde vêm os números (organização, soma, truncamento).
const scopeText = computed(() => {
  if (organizationScope.value) return `Organização: ${organizationScope.value.name}`;
  const all = allScope.value;
  if (!all) return '';
  const plural = (n: number) => `${n} ${n === 1 ? 'organização' : 'organizações'}`;
  if (all.truncated) return `Todas as organizações: soma das primeiras ${all.listed} (há mais organizações além destas)`;
  return `Todas as organizações: soma de ${plural(all.listed)}`;
});
const failureNotice = computed(() => {
  const all = allScope.value;
  if (!all || all.failed === 0) return '';
  return `Os totais incluem ${all.included} de ${all.listed} organizações: ${all.failed} não responderam ao SERVER e ficaram de fora da soma.`;
});

// Estados observados em ordem fixa; a cor é só reforço: legenda leva rótulo, contagem e percentual.
const OBSERVED_ORDER: { key: string; color: string; hatched?: boolean }[] = [
  { key: 'reachable', color: 'var(--ok)' },
  { key: 'unreachable', color: 'var(--err)' },
  { key: 'degraded', color: 'var(--warn)' },
  { key: 'auth_failed', color: 'var(--info)' },
  { key: 'collection_failed', color: 'var(--err)', hatched: true }, // mesma família de falha de "Inalcançável", distinta pela hachura
  { key: 'unknown', color: 'var(--mfg)' },
];
const health = computed<HealthRow[]>(() => OBSERVED_ORDER.map(({ key, color, hatched }) => ({
  key, color, hatched, label: ASSET_OBSERVED_STATUS[key].label, count: props.summary?.by_observed_status[key] ?? 0,
  href: devicesHref.value ? `${devicesHref.value}?observed_status=${key}` : null,
})));

const statusNote = computed(() => {
  const parts = Object.entries(props.summary?.by_status ?? {}).filter(([, count]) => count > 0).map(([key, count]) => `${ASSET_ADMIN_STATUS[key]?.label ?? key}: ${count}`);
  return parts.length ? parts : ['Nenhum dispositivo cadastrado'];
});

// Fabricantes: barras proporcionais ao maior grupo; "Outros" e "Não informado" são grupos neutros.
const vendorRows = computed(() => {
  const vendor = props.summary?.by_vendor;
  if (!vendor) return [];
  const rows = vendor.top.map((row) => ({ name: row.vendor, count: row.count, neutral: false }));
  if (vendor.other_count > 0) rows.push({ name: 'Outros', count: vendor.other_count, neutral: true });
  if (vendor.unspecified_count > 0) rows.push({ name: 'Não informado', count: vendor.unspecified_count, neutral: true });
  return rows;
});
const vendorMax = computed(() => Math.max(1, ...vendorRows.value.map((row) => row.count)));

const pendingKpis = [
  { title: 'Em conformidade', note: 'sem dados de conformidade ainda' },
  { title: 'Alertas críticos', note: 'sem dados de alertas ainda' },
];
const pendingKpisAfter = [
  { title: 'Mudanças de config', note: 'sem dados de coleta ainda' },
];
const errorText = computed(() => ({
  unavailable: { title: 'Não foi possível consultar o SERVER', body: 'Os números da Visão geral não estão disponíveis agora. Nenhum valor é exibido sem confirmação do SERVER.', retry: true },
  forbidden: { title: 'Sem permissão para ver esta organização', body: 'Sua conta não pode consultar os dispositivos desta organização. Escolha outra na barra superior ou peça acesso a um administrador.', retry: false },
  not_found: { title: 'Organização não encontrada', body: 'O SERVER não encontrou esta organização, ou ela não está visível para sua conta. Escolha outra na barra superior.', retry: false },
}[props.problem ?? 'unavailable']));
</script>

<template>
  <AppLayout title="Visão geral" :user="user" :server-state="serverState">
    <div class="screen" data-screen-label="Visão geral" :aria-busy="loading">
      <div class="ov-toolbar">
        <span v-if="scopeText" class="ov-scope">{{ scopeText }}</span>
        <span class="ov-updated"><i class="ov-dot" aria-hidden="true"></i>Atualizado às {{ updatedAt }}</span>
        <button v-if="operational?.state === 'not_loaded'" class="ui-btn ui-btn-outline" type="button" @click="router.reload({ data: { activity: 1 } })">Carregar dados detalhados</button>
        <button class="ui-btn ui-btn-outline" type="button" @click="router.reload()">Atualizar</button>
      </div>

      <div v-if="problem" class="panel">
        <div class="state state-error" role="alert">
          <strong>{{ errorText.title }}</strong>
          <span>{{ errorText.body }}</span>
          <button v-if="errorText.retry" class="ui-btn ui-btn-outline" type="button" @click="router.reload()">Tentar novamente</button>
        </div>
      </div>

      <div v-else-if="scope?.kind === 'none'" class="panel">
        <div class="state">
          <strong>Nenhuma organização disponível</strong>
          <span>Sua conta ainda não tem vínculo com nenhuma organização, então não há dispositivos para resumir. Peça a um administrador que vincule sua conta.</span>
        </div>
      </div>

      <template v-else-if="summary">
        <p v-if="failureNotice" class="notice" data-tone="warn" role="status">{{ failureNotice }}</p>

        <div class="ov-kpis">
          <component :is="devicesHref ? Link : 'div'" v-bind="devicesHref ? { href: devicesHref } : {}" class="ov-kpi" :data-link="devicesHref ? '' : undefined">
            <div class="ov-kpi-label">Dispositivos</div>
            <div class="ov-kpi-value">{{ summary.total }}</div>
            <div class="ov-kpi-note"><span v-for="part in statusNote" :key="part" class="ov-kpi-part">{{ part }}</span></div>
          </component>
          <div v-for="kpi in pendingKpis" :key="kpi.title" class="ov-kpi">
            <div class="ov-kpi-label">{{ kpi.title }}</div>
            <div class="ov-kpi-value ov-kpi-pending"><span aria-hidden="true">—</span><span class="sr-only">Sem dados</span></div>
            <div class="ov-kpi-note">Em breve · {{ kpi.note }}</div>
          </div>
          <div class="ov-kpi" data-kpi="jobs">
            <div class="ov-kpi-label">Jobs nas últimas 24 h</div>
            <div v-if="jobsKpi.value === null" class="ov-kpi-value ov-kpi-pending"><span aria-hidden="true">—</span><span class="sr-only">Sem dados</span></div>
            <div v-else class="ov-kpi-value">{{ jobsKpi.value }}<span class="v4-kpi-of">/{{ jobsKpi.total }}</span> <span class="v4-kpi-unit">concluídos</span></div>
            <div v-if="jobsKpi.counts && jobsKpi.total" class="v4-kpi-bar" role="img" :aria-label="`${jobsKpi.counts.completed} concluídos, ${jobsKpi.counts.failed} falhas, ${jobsKpi.counts.uncertain} incertos, ${jobsKpi.total - jobsKpi.counts.completed - jobsKpi.counts.failed - jobsKpi.counts.uncertain} em andamento ou cancelados`">
              <i :style="{ width: `${(jobsKpi.counts.completed / jobsKpi.total) * 100}%`, background: 'var(--pri)' }"></i><i :style="{ width: `${(jobsKpi.counts.uncertain / jobsKpi.total) * 100}%`, background: 'var(--warn)' }"></i><i :style="{ width: `${(jobsKpi.counts.failed / jobsKpi.total) * 100}%`, background: 'var(--err)' }"></i>
            </div>
            <div class="ov-kpi-note">{{ jobsKpi.note }}<template v-if="jobsKpi.counts && jobsKpi.total"> · {{ jobsKpi.counts.failed }} {{ jobsKpi.counts.failed === 1 ? 'falha' : 'falhas' }}</template></div>
          </div>
          <div v-for="kpi in pendingKpisAfter" :key="kpi.title" class="ov-kpi">
            <div class="ov-kpi-label">{{ kpi.title }}</div>
            <div class="ov-kpi-value ov-kpi-pending"><span aria-hidden="true">—</span><span class="sr-only">Sem dados</span></div>
            <div class="ov-kpi-note">Em breve · {{ kpi.note }}</div>
          </div>
        </div>

        <div class="ov-grid" data-min="300">
          <JobsChart class="ov-span2" :operational="operational ?? null" :scope-kind="scopeKind" :now-seconds="nowSeconds" />
          <OverviewCard title="Saúde da frota">
            <div v-if="summary.total === 0" class="ov-empty"><span>Nenhum dispositivo cadastrado.</span></div>
            <HealthDonut v-else :rows="health" :total="summary.total" />
            <p class="ov-footnote">Estado observado de cada dispositivo, como o SERVER o registrou.</p>
          </OverviewCard>
        </div>

        <div class="ov-grid" data-min="280">
          <OverviewCard title="Conformidade por site" empty="Sem dados de conformidade ainda: chega com a onda de políticas e conformidade." />
          <AgentsCard :operational="operational ?? null" :scope-kind="scopeKind" :organization-id="organizationScope?.id ?? null" :now-seconds="nowSeconds" />
          <OverviewCard title="Por fabricante">
            <div v-if="vendorRows.length === 0" class="ov-empty"><span>Nenhum fabricante informado nos dispositivos.</span></div>
            <ul v-else class="ov-vendors" aria-label="Dispositivos por fabricante">
              <li v-for="row in vendorRows" :key="row.name" class="ov-vendor">
                <span class="ov-vendor-name" :title="row.name" :data-neutral="row.neutral || undefined">{{ row.name }}</span>
                <span class="ov-bar" aria-hidden="true"><span class="ov-bar-fill" :data-neutral="row.neutral || undefined" :style="{ width: `${(row.count / vendorMax) * 100}%` }"></span></span>
                <span class="ov-vendor-n mono">{{ row.count }}</span>
              </li>
            </ul>
          </OverviewCard>
        </div>

        <div class="ov-grid" data-min="300">
          <AttentionCard :operational="operational ?? null" :scope-kind="scopeKind" :organization-id="organizationScope?.id ?? null" :now-seconds="nowSeconds" />
          <OverviewCard title="Divergências recentes" flush empty="Sem dados de conformidade ainda: chega com a onda de políticas e conformidade." />
          <OverviewCard title="Atividade recente" flush>
            <template #aside>
              <Link v-if="activity && (activity.state === 'ready' || activity.state === 'not_loaded')" class="ov-aside" :href="activity.href">Ver tudo<span class="sr-only"> da atividade</span></Link>
              <span v-else class="ov-aside">auditoria</span>
            </template>
            <div v-if="!activity || activity.state === 'unavailable'" class="ov-empty" role="alert">
              <strong>Não foi possível consultar a atividade</strong>
              <span>O SERVER não respondeu. Nenhum evento é exibido sem a confirmação dele.</span>
              <button class="ui-btn ui-btn-outline" type="button" @click="router.reload()">Tentar novamente</button>
            </div>
            <div v-else-if="activity.state === 'not_loaded'" class="ov-empty">
              <span>Cada leitura da auditoria pelo administrador global fica registrada na própria trilha. Carregue só quando precisar.</span>
              <button class="ui-btn ui-btn-outline" type="button" @click="router.reload({ data: { activity: 1 } })">Carregar atividade recente</button>
            </div>
            <div v-else-if="activity.state === 'forbidden'" class="ov-empty">
              <strong>Sem permissão para ver a atividade</strong>
              <span>Só os administradores da organização e o administrador global leem a trilha de auditoria.</span>
            </div>
            <div v-else-if="activity.events.length === 0" class="ov-empty"><span>Nenhum evento registrado ainda.</span></div>
            <ul v-else class="w3-recent" aria-label="Eventos mais recentes">
              <li v-for="event in activity.events" :key="event.id">
                <span class="mono ellipsis" :title="event.action">{{ event.action }}</span>
                <StatusPill v-bind="outcomeLabel(event.outcome)" />
                <time class="w3-recent-when" :datetime="new Date(event.occurred_at_unix_seconds * 1000).toISOString()">{{ formatUnix(event.occurred_at_unix_seconds) }}</time>
              </li>
            </ul>
          </OverviewCard>
        </div>

        <OrganizationsPanel v-if="allScope" :user="user" :organizations="organizations" :next-cursor="nextCursor" :server-state="serverState" :success="success" base-path="/organizations" />
      </template>
    </div>
  </AppLayout>
</template>
