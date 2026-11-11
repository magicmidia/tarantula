<script setup lang="ts">
import { Link, router } from '@inertiajs/vue3';
import { computed } from 'vue';
import AlertActions from '../../Components/AlertActions.vue';
import AlertsLayout from '../../Components/AlertsLayout.vue';
import { ago, countFor, detailPairs, isSilenced, SEVERITIES, subjectText, TYPES, typeLabel, type Alert, type AlertCounts, type AlertState, type Caps, type Severity } from '../../lib/alerts';
import { formatUnix } from '../../lib/activity';
import { useNavigating } from '../../lib/navigating';

type Page = { state: 'ready' | 'forbidden' | 'not_found' | 'busy' | 'unavailable'; data: Alert[]; nextCursor: string | null; counts: AlertCounts | null; retryAfter: number | null };
const props = defineProps<{
  user: { username: string; display_name: string; is_global_administrator: boolean } | null; serverState: 'ready' | 'unavailable'; organizationId: string; caps: Caps;
  page: Page; filters: { state: AlertState | null; severity: Severity | null; type: string | null; silenced: '1' | null }; cursor: string | null; success?: string | null;
}>();

const base = computed(() => `/organizations/${encodeURIComponent(props.organizationId)}/alerts`);
const state = computed<AlertState>(() => props.filters.state ?? 'open');
const loading = useNavigating();
const now = computed(() => Math.floor(Date.now() / 1000));
const tabs = computed(() => (['open', 'acknowledged', 'resolved'] as AlertState[]).map((key) => ({ key, label: { open: 'Abertos', acknowledged: 'Reconhecidos', resolved: 'Resolvidos' }[key], n: countFor(props.page.counts, key, null) })));
const severityCount = (severity: Severity | null) => countFor(props.page.counts, state.value, severity);

function query(patch: Partial<{ state: string; severity: string | null; type: string | null; silenced: string | null; cursor: string | null }>) {
  const next = { state: state.value as string, severity: props.filters.severity, type: props.filters.type, silenced: props.filters.silenced, cursor: null as string | null, ...patch };
  return Object.fromEntries(Object.entries(next).filter(([, value]) => value)) as Record<string, string>;
}
function go(patch: Parameters<typeof query>[0]) { router.get(base.value, query(patch), { preserveScroll: true, preserveState: true }); }
const summary = (alert: Alert) => detailPairs(alert.detail).slice(0, 2).map((pair) => `${pair.label}: ${pair.value}`).join(' · ');
const types = computed(() => Object.keys(TYPES).sort((a, b) => TYPES[a].localeCompare(TYPES[b], 'pt-BR')));
const emptyText = computed(() => props.filters.severity || props.filters.type || props.filters.silenced ? 'Nenhum alerta com estes filtros. Limpe os filtros para ver os demais.'
  : state.value === 'open' ? 'Nenhum alerta aberto. Isso vale só para os tipos que o SERVER já consegue medir; alguns tipos ainda não têm fonte.' : 'Nada nesta aba.');
</script>

<template>
  <AlertsLayout active="alerts" :organization-id="organizationId" :caps="caps" :user="user" :server-state="serverState">
    <nav class="w4-tabs" aria-label="Estado dos alertas">
      <Link v-for="tab in tabs" :key="tab.key" class="w4-tab" :href="base" :data="query({ state: tab.key, cursor: null })" preserve-scroll :aria-current="state === tab.key ? 'page' : undefined">
        {{ tab.label }}<span v-if="tab.n !== null" class="alert-count">{{ tab.n }}</span>
      </Link>
    </nav>

    <p v-if="success" class="notice" data-tone="ok" role="status">{{ success }}</p>

    <div class="w4-card">
      <div class="w4-bar">
        <div class="chips" role="group" aria-label="Filtrar por severidade">
          <button class="chip" type="button" :aria-pressed="filters.severity === null" @click="go({ severity: null })">Todas<span v-if="severityCount(null) !== null" class="alert-count">{{ severityCount(null) }}</span></button>
          <button v-for="(info, key) in SEVERITIES" :key="key" class="chip" type="button" :aria-pressed="filters.severity === key" @click="go({ severity: key })">
            {{ info.label }}<span v-if="severityCount(key) !== null" class="alert-count">{{ severityCount(key) }}</span>
          </button>
          <button class="chip" type="button" :aria-pressed="filters.silenced === '1'" :title="'Alertas não resolvidos que estão silenciados agora'" @click="go({ silenced: filters.silenced ? null : '1' })">
            Silenciados<span v-if="page.counts" class="alert-count">{{ page.counts.silenced }}</span>
          </button>
        </div>
        <div class="w4-bar-group">
          <label class="sr-only" for="alert-type">Tipo de alerta</label>
          <span class="ui-select"><select id="alert-type" class="ui-input alert-type" :value="filters.type ?? ''" @change="go({ type: ($event.target as HTMLSelectElement).value || null })">
            <option value="">Todos os tipos</option>
            <option v-for="code in types" :key="code" :value="code">{{ TYPES[code] }}</option>
          </select></span>
        </div>
      </div>

      <div v-if="page.state === 'forbidden'" class="state" role="status"><strong>Sem permissão para ver os alertas</strong><span>O SERVER não liberou os alertas desta organização para a sua conta (sem vínculo ativo, ou a organização está suspensa).</span></div>
      <div v-else-if="page.state !== 'ready'" class="state state-error" role="alert">
        <strong>Não foi possível consultar os alertas</strong>
        <span>{{ page.state === 'busy' ? 'O SERVER pediu para esperar um pouco' : 'O SERVER não respondeu ou devolveu uma resposta inesperada' }}. A lista não é mostrada como vazia: não se sabe o que há nela. Nada foi alterado.</span>
        <button class="ui-btn ui-btn-outline" type="button" @click="router.reload()">Tentar novamente</button>
      </div>
      <div v-else-if="page.data.length === 0" class="state"><strong>{{ filters.severity || filters.type || filters.silenced ? 'Nenhum alerta' : state === 'open' ? 'Nenhum alerta aberto' : 'Nenhum alerta aqui' }}</strong><span>{{ emptyText }}</span><Link v-if="caps.admin" class="ui-btn ui-btn-outline" :href="`${base}/settings`">Ver tipos e fontes</Link></div>
      <ul v-else class="alert-list" :aria-busy="loading" aria-label="Alertas">
        <li v-for="alert in page.data" :key="alert.id" class="alert-row">
          <span class="alert-dot" :data-tone="SEVERITIES[alert.severity]?.tone ?? 'neutral'" aria-hidden="true"></span>
          <div class="alert-main">
            <div class="alert-head">
              <Link class="alert-title" :href="`${base}/${encodeURIComponent(alert.id)}`">{{ typeLabel(alert.type) }}</Link>
              <span class="alert-sev" :data-tone="SEVERITIES[alert.severity]?.tone ?? 'neutral'">{{ SEVERITIES[alert.severity]?.label ?? alert.severity }}</span>
              <span v-if="isSilenced(alert, now)" class="pill" data-tone="warn" :title="`Silenciado até ${formatUnix(alert.silenced_until_unix_seconds!)}`">Silenciado até {{ formatUnix(alert.silenced_until_unix_seconds!) }}</span>
              <span v-if="alert.state === 'resolved'" class="pill" :data-tone="alert.resolution === 'manual' ? 'info' : 'ok'">{{ alert.resolution === 'manual' ? 'Resolvido por uma pessoa' : 'Resolvido pelo sistema' }}</span>
              <span v-if="alert.recurrence_of" class="pill" data-tone="warn" title="A condição voltou depois de resolvida">Reincidência</span>
            </div>
            <div class="alert-sub"><span class="mono">{{ subjectText(alert.subject) }}</span><template v-if="summary(alert)"> · {{ summary(alert) }}</template> · {{ ago(alert.last_seen_at_unix_seconds, now) }}<template v-if="alert.occurrences > 1"> · {{ alert.occurrences }} ocorrências</template></div>
          </div>
          <AlertActions :organization-id="organizationId" :alert="alert" :caps="caps" compact />
        </li>
      </ul>

      <div v-if="page.state === 'ready' && (page.nextCursor || cursor)" class="w4-foot">
        <span>{{ page.data.length }} {{ page.data.length === 1 ? 'alerta' : 'alertas' }} nesta página, do mais novo ao mais antigo</span>
        <nav class="foot-actions" aria-label="Paginação dos alertas">
          <button v-if="cursor" class="page-btn" type="button" @click="go({ cursor: null })">‹ Início</button>
          <button v-if="page.nextCursor" class="page-btn" type="button" @click="go({ cursor: page.nextCursor })">Mais antigos ›</button>
        </nav>
      </div>
    </div>
  </AlertsLayout>
</template>
