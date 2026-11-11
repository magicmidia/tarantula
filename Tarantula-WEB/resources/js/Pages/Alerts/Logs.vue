<script setup lang="ts">
import { router } from '@inertiajs/vue3';
import { computed, nextTick, onBeforeUnmount, ref, watch } from 'vue';
import AlertsLayout from '../../Components/AlertsLayout.vue';
import ProblemReportDialog from '../../Components/ProblemReportDialog.vue';
import { formatUnix } from '../../lib/activity';
import type { Caps } from '../../lib/alerts';
import { COMPONENTS, LEVEL_LABEL, LEVELS, lineText, mergeLines, pollQuery, PERIODS, type LogCounters, type LogEntry, type LogFilters } from '../../lib/agentLogs';
import { requestJson } from '../../lib/jsonApi';
import { startPolling } from '../../lib/polling';

type Agent = { id: string; label: string | null; binding_status: string; presence: string | null };
type Report = { id: string; created_at_unix_seconds: number; expires_at_unix_seconds: number; size_bytes: number; agent_id: string | null; mine: boolean };
type Logs = { state: string; data: LogEntry[]; cursor: string | null; nextCursor: string | null; counters: LogCounters | null; retryAfter: number | null };
const props = defineProps<{
  user: { username: string; display_name: string; is_global_administrator: boolean } | null; serverState: 'ready' | 'unavailable'; organizationId: string; caps: Caps;
  agents: { state: string; data: Agent[] }; selected: string | null; filters: LogFilters; logs: Logs; reports: { state: string; data: Report[] }; error?: string | null;
}>();

const base = computed(() => `/organizations/${encodeURIComponent(props.organizationId)}`);
const lines = ref<LogEntry[]>([...props.logs.data]);
const cursor = ref<string | null>(props.logs.cursor);
const counters = ref<LogCounters | null>(props.logs.counters);
const live = ref(false);
const stale = ref(false);
const liveError = ref('');
const trimmed = ref(0);
const reportOpen = ref(false);
const box = ref<HTMLElement | null>(null);
let stop: (() => void) | null = null;
let startedAt = 0;

// Nova consulta (agente, filtro ou página) do SERVER: recomeça a lista e desliga o "ao vivo" (ele seguiria o log antigo).
watch(() => props.logs, (logs) => { lines.value = [...logs.data]; cursor.value = logs.cursor; counters.value = logs.counters; trimmed.value = 0; live.value = false; });
watch(live, (on) => {
  stop?.(); stop = null; stale.value = false; liveError.value = '';
  if (!on || !props.selected) return;
  startedAt = Math.floor(Date.now() / 1000);
  stop = startPolling({ baseMs: 2000, tick: poll, onState: (state) => { stale.value = state.stale; } });
});
onBeforeUnmount(() => stop?.());

async function poll() {
  const agent = props.selected;
  if (!agent) return { ok: true };
  const result = await requestJson<Logs>('GET', `${base.value}/agents/${agent}/logs/poll?${pollQuery(props.filters, cursor.value, startedAt)}`);
  if (!result.ok) return { ok: false, retryAfter: result.retryAfter };
  const body = result.body;
  if (body.state === 'forbidden') { live.value = false; liveError.value = 'O SERVER não liberou o log deste AGENT para a sua conta: o “ao vivo” foi desligado.'; return { ok: true }; }
  if (body.state !== 'ready') return { ok: false, retryAfter: body.retryAfter };
  const stick = box.value ? box.value.scrollHeight - box.value.scrollTop - box.value.clientHeight < 24 : false;
  const merged = mergeLines(lines.value, body.data);
  lines.value = merged.lines; trimmed.value += merged.trimmed;
  cursor.value = body.cursor ?? cursor.value;
  counters.value = body.counters ?? counters.value;
  if (stick) void nextTick(() => { if (box.value) box.value.scrollTop = box.value.scrollHeight; });
  return { ok: true };
}

function visit(patch: Record<string, string | null>) {
  const query = Object.fromEntries(Object.entries({ agent: props.selected, level: props.filters.level, component: props.filters.component, code: props.filters.code, period: props.filters.period === '1h' ? null : props.filters.period, ...patch }).filter(([, v]) => v)) as Record<string, string>;
  router.get(`${base.value}/agent-logs`, query, { preserveScroll: true, preserveState: true });
}
const downloadHref = computed(() => {
  if (!props.selected) return null;
  const query = new URLSearchParams(Object.entries({ level: props.filters.level, component: props.filters.component, code: props.filters.code, period: props.filters.period }).filter(([, v]) => v) as [string, string][]);
  return `${base.value}/agents/${props.selected}/logs/download?${query}`;
});
const time = (seconds: number) => new Date(seconds * 1000).toLocaleTimeString('pt-BR');
const agentName = (agent: Agent) => agent.label ?? agent.id.slice(0, 8);
const kb = (bytes: number) => `${Math.max(1, Math.round(bytes / 1024))} KiB`;
</script>

<template>
  <AlertsLayout active="logs" :organization-id="organizationId" :caps="caps" :user="user" :server-state="serverState">
    <div v-if="logs.state === 'forbidden' || agents.state === 'forbidden'" class="w4-card"><div class="state" role="status"><strong>Sem permissão para ver os logs do AGENT</strong><span>Só administradores e operadores leem o log. Quem apenas consulta (leitor) vê os alertas, mas não o log do AGENT.</span></div></div>
    <div v-else-if="agents.state !== 'ready'" class="w4-card"><div class="state state-error" role="alert"><strong>Não foi possível listar os AGENTs</strong><span>O SERVER não respondeu ou devolveu uma resposta inesperada. Nada é mostrado como vazio.</span><button class="ui-btn ui-btn-outline" type="button" @click="router.reload()">Tentar novamente</button></div></div>
    <div v-else-if="agents.data.length === 0" class="w4-card"><div class="state"><strong>Nenhum AGENT vinculado a esta organização</strong><span>O log vem dos AGENTs. Inscreva um AGENT em Configurações › Agentes para ver as entradas aqui.</span></div></div>

    <template v-else>
      <p v-if="error" class="notice" data-tone="err" role="alert">{{ error }}</p>
      <div class="w4-card">
        <div class="w4-bar">
          <span class="alert-card-title">Log do AGENT</span>
          <div class="w4-bar-group">
            <button class="chip" type="button" :aria-pressed="live" :disabled="!selected || logs.state !== 'ready'" title="Consulta o SERVER a cada 2 s, só com esta aba visível" @click="live = !live">{{ live ? 'Ao vivo: ligado' : 'Ao vivo' }}</button>
            <label class="sr-only" for="log-agent">AGENT</label>
            <span class="ui-select"><select id="log-agent" class="ui-input alert-type" :value="selected ?? ''" @change="visit({ agent: ($event.target as HTMLSelectElement).value || null, after: null })">
              <option v-if="!selected" value="" disabled>Escolha um AGENT</option>
              <option v-else-if="!agents.data.some((agent) => agent.id === selected)" :value="selected">AGENT {{ selected.slice(0, 8) }} (fora da lista)</option>
              <option v-for="agent in agents.data" :key="agent.id" :value="agent.id">{{ agentName(agent) }}{{ agent.binding_status === 'active' ? '' : ' (vínculo encerrado)' }}</option>
            </select></span>
            <a v-if="downloadHref" class="chip" :href="downloadHref" download title="Baixa em NDJSON o período escolhido (até 7 dias e 10 MiB)">Baixar</a>
          </div>
        </div>
        <div class="w4-bar">
          <div class="chips" role="group" aria-label="Filtrar por nível">
            <button v-for="level in LEVELS" :key="level.label" class="chip" type="button" :aria-pressed="filters.level === level.key" @click="visit({ level: level.key, after: null })">{{ level.label }}</button>
          </div>
          <div class="w4-bar-group">
            <label class="sr-only" for="log-component">Componente</label>
            <span class="ui-select"><select id="log-component" class="ui-input alert-type" :value="filters.component ?? ''" @change="visit({ component: ($event.target as HTMLSelectElement).value || null, after: null })">
              <option value="">Todos os componentes</option>
              <option v-for="(label, key) in COMPONENTS" :key="key" :value="key">{{ label }}</option>
            </select></span>
            <label class="sr-only" for="log-period">Período</label>
            <span class="ui-select"><select id="log-period" class="ui-input alert-type" :value="filters.period" @change="visit({ period: ($event.target as HTMLSelectElement).value, after: null })">
              <option v-for="(label, key) in PERIODS" :key="key" :value="key">{{ label }}</option>
            </select></span>
          </div>
        </div>

        <p v-if="liveError" class="notice" data-tone="warn" role="alert">{{ liveError }}</p>
        <p v-if="stale" class="notice" data-tone="warn" role="status">“Ao vivo” desatualizado: as últimas consultas ao SERVER falharam. Tentando de novo com intervalo crescente.</p>
        <div v-if="logs.state === 'idle'" class="state" role="status"><strong>Escolha um AGENT</strong><span>O log só é lido quando você escolhe o AGENT: cada leitura fica registrada na auditoria do SERVER.</span></div>
        <div v-else-if="logs.state === 'not_found'" class="state state-error" role="alert"><strong>AGENT não encontrado nesta organização</strong><span>O SERVER não conhece este AGENT aqui (a lista mostra só os 100 primeiros). Escolha outro AGENT da lista.</span></div>
        <div v-else-if="logs.state !== 'ready'" class="state state-error" role="alert"><strong>{{ logs.state === 'forbidden' ? 'Sem permissão' : 'Não foi possível consultar o log' }}</strong><span>O SERVER não respondeu ou recusou a consulta{{ logs.state === 'busy' && logs.retryAfter ? ` (espere ${logs.retryAfter} s)` : '' }}. O log não é mostrado como vazio.</span><button class="ui-btn ui-btn-outline" type="button" @click="router.reload()">Tentar novamente</button></div>
        <div v-else ref="box" class="log-box" role="log" aria-label="Entradas do log do AGENT" :aria-live="live ? 'off' : undefined" tabindex="0">
          <p v-if="lines.length === 0" class="log-empty">Nenhuma entrada neste período{{ filters.level || filters.component || filters.code ? ' com estes filtros' : '' }}. O AGENT envia o log em lotes; uma lista vazia aqui não prova que ele está parado.</p>
          <div v-for="entry in lines" :key="entry.id" class="log-line" :data-level="entry.level">
            <span class="log-time" :title="`Recebido ${formatUnix(entry.received_at_unix_seconds)}${entry.observed_at_unix_seconds ? ` · relógio do AGENT: ${formatUnix(entry.observed_at_unix_seconds)} (só evidência)` : ''}`">{{ time(entry.received_at_unix_seconds) }}</span>
            <span class="log-level">{{ LEVEL_LABEL[entry.level] ?? entry.level }}</span>
            <span class="log-msg">{{ lineText(entry) }}</span>
          </div>
        </div>
        <div v-if="logs.state === 'ready'" class="w4-foot">
          <span>{{ lines.length }} {{ lines.length === 1 ? 'entrada' : 'entradas' }}<template v-if="trimmed"> · {{ trimmed }} mais antigas saíram da tela (limite de 1.000)</template></span>
          <span v-if="counters" class="log-counters" aria-label="O que não foi guardado">
            descartadas pelo AGENT: <strong>{{ counters.dropped }}</strong> · lotes recusados: <strong>{{ counters.rejected_batches }}</strong> · expulsas pelo teto: <strong>{{ counters.evicted }}</strong>
            <template v-if="counters.last_batch_at_unix_seconds"> · último lote {{ formatUnix(counters.last_batch_at_unix_seconds) }}</template>
          </span>
          <nav class="foot-actions" aria-label="Paginação do log">
            <button v-if="logs.nextCursor" class="page-btn" type="button" @click="visit({ after: logs.nextCursor })">Mais entradas ›</button>
          </nav>
        </div>
      </div>

      <section class="panel" aria-labelledby="reports-title">
        <div class="panel-head ops-head">
          <div><h2 id="reports-title" class="panel-title">Relatórios de problema</h2><p class="panel-desc">Pacote de diagnóstico sanitizado, só para download, que vale 24 horas. Nada é enviado a terceiros.</p></div>
          <button class="ui-btn ui-btn-primary" type="button" @click="reportOpen = true">Gerar relatório de problema</button>
        </div>
        <div v-if="reports.state !== 'ready'" class="state"><strong>{{ reports.state === 'forbidden' ? 'Sem permissão' : 'Não foi possível listar os relatórios' }}</strong><span>{{ reports.state === 'forbidden' ? 'Só administradores e operadores geram e baixam relatórios.' : 'O SERVER não respondeu. Isso não prova que não haja relatórios.' }}</span></div>
        <div v-else-if="reports.data.length === 0" class="state"><strong>Nenhum relatório ativo</strong><span>Os relatórios expiram em 24 horas. Gere um quando precisar descrever um problema.</span></div>
        <ul v-else class="report-list">
          <li v-for="report in reports.data" :key="report.id"><span><span class="mono">{{ report.id.slice(0, 12) }}</span> · {{ formatUnix(report.created_at_unix_seconds) }} · {{ kb(report.size_bytes) }} · expira {{ formatUnix(report.expires_at_unix_seconds) }}{{ report.mine ? '' : ' · de outra pessoa' }}</span>
            <a class="ui-btn ui-btn-outline" :href="`${base}/problem-reports/${encodeURIComponent(report.id)}/download`">Baixar</a></li>
        </ul>
      </section>
      <ProblemReportDialog v-if="reportOpen" :organization-id="organizationId" screen="/o/agent-logs" @close="reportOpen = false" />
    </template>
  </AlertsLayout>
</template>
