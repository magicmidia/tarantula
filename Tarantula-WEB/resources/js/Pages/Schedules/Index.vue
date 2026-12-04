<script setup lang="ts">
import { Link, router } from '@inertiajs/vue3';
import { computed, nextTick, ref, watch } from 'vue';
import AppLayout from '../../Components/AppLayout.vue';
import OperationConfirm from '../../Components/Assets/OperationConfirm.vue';
import ChangeWindowDialog from '../../Components/ChangeWindowDialog.vue';
import ScheduleDialog from '../../Components/ScheduleDialog.vue';
import StatusPill from '../../Components/StatusPill.vue';
import { formatUnix } from '../../lib/activity';
import { ago, type Caps } from '../../lib/alerts';
import { AUTH_DAYS, cadenceText, cancellable, durationText, effectiveOf, executionState, KINDS, scheduleActions, scopeText, targetText, type ChangeWindow, type Execution, type Pickers, type Schedule } from '../../lib/schedules';
import { useAction } from '../../lib/useAction';

type List<T> = { state: string; data: T[]; nextCursor: string | null; retryAfter: number | null };
const props = defineProps<{
  user: { username: string; display_name: string; is_global_administrator: boolean } | null; serverState: 'ready' | 'unavailable'; organizationId: string; caps: Caps;
  tab: 'agendas' | 'execucoes' | 'janelas'; filters: { kind: string | null; state: string | null }; list: List<Schedule | Execution | ChangeWindow>; selected: string | null; executions: List<Execution> | null;
  pickers?: Pickers; success?: string | null;
}>();

const base = computed(() => `/organizations/${encodeURIComponent(props.organizationId)}`);
const now = Math.floor(Date.now() / 1000);
const schedules = computed(() => (props.tab === 'agendas' ? props.list.data as Schedule[] : []));
const runs = computed(() => (props.tab === 'execucoes' ? props.list.data as Execution[] : []));
const windows = computed(() => (props.tab === 'janelas' ? props.list.data as ChangeWindow[] : []));
const when = (seconds: number | null | undefined) => (seconds ? formatUnix(seconds) : '—');
const selectedSchedule = computed(() => schedules.value.find((s) => s.id === props.selected) ?? null);

const TABS = [{ key: 'agendas', label: 'Agendas' }, { key: 'execucoes', label: 'Execuções do SERVER' }, { key: 'janelas', label: 'Janelas de mudança' }] as const;
function nav(patch: Record<string, string | null>) {
  const query = Object.fromEntries(Object.entries({ tab: props.tab === 'agendas' ? null : props.tab, kind: props.filters.kind, state: props.filters.state, schedule: props.selected, ...patch }).filter(([, v]) => v)) as Record<string, string>;
  router.get(`${base.value}/schedules`, query, { preserveScroll: true, preserveState: true });
}

// --- agendas: pausar / retomar / executar / remover / cancelar execução, cada uma com o seu efeito dito (nunca "tem certeza?" genérico) ---
const pause = useAction('schedule-pause');
const resume = useAction('schedule-resume');
const run = useAction('schedule-run');
const remove = useAction('schedule-remove');
const cancel = useAction('schedule-cancel');
const toggleError = computed(() => pause.errors.value.schedule ?? pause.errors.value.revision ?? '');
type Confirm = { kind: 'resume' | 'run' | 'remove' | 'cancel'; schedule: Schedule; execution?: Execution };
const confirming = ref<Confirm | null>(null);
const renewDays = ref<number | null>(null);
const action = (kind: Confirm['kind']) => ({ resume, run, remove, cancel }[kind]);
const confirmError = computed(() => (confirming.value ? action(confirming.value.kind).errors.value.schedule ?? action(confirming.value.kind).errors.value.valid_days ?? action(confirming.value.kind).errors.value.revision ?? '' : ''));
const confirmBusy = computed(() => resume.form.processing || run.form.processing || remove.form.processing || cancel.form.processing);
function ask(kind: Confirm['kind'], schedule: Schedule, execution?: Execution) {
  for (const a of [resume, run, remove, cancel]) a.form.clearErrors();
  renewDays.value = kind === 'resume' && schedule.effective_state === 'authorization_expired' ? 30 : null;
  confirming.value = { kind, schedule, execution };
}
function pauseNow(schedule: Schedule) { pause.form.clearErrors(); void pause.run('post', `${base.value}/schedules/${encodeURIComponent(schedule.id)}/pause`, { id: schedule.id, revision: schedule.revision }); }
// A chave só reflete o que o SERVER confirmar: o clique não a move; pausar envia na hora e retomar abre a confirmação (pode renovar a autorização).
function onToggle(schedule: Schedule, event: Event) {
  (event.target as HTMLInputElement).checked = schedule.state === 'active';
  if (schedule.state === 'active') pauseNow(schedule); else ask('resume', schedule);
}
function confirmNow() {
  const c = confirming.value;
  if (!c) return;
  const url = `${base.value}/schedules/${encodeURIComponent(c.schedule.id)}`;
  const done = () => { confirming.value = null; };
  if (c.kind === 'resume') void resume.run('post', `${url}/resume`, { id: c.schedule.id, revision: c.schedule.revision, ...(renewDays.value ? { valid_days: renewDays.value } : {}) }, done);
  else if (c.kind === 'run') void run.run('post', `${url}/run`, { id: c.schedule.id, confirm: true }, done);
  else if (c.kind === 'remove') void remove.run('delete', url, { id: c.schedule.id, revision: c.schedule.revision, confirm: true }, done);
  else void cancel.run('post', `${url}/executions/${encodeURIComponent(c.execution!.id)}/cancel`, { id: c.execution!.id, confirm: true }, done);
}
// Dado novo do SERVER (412 ou execução que terminou): a confirmação aberta usa a revisão atual ou fecha.
watch(() => props.list.data, () => {
  const c = confirming.value;
  if (!c) return;
  const fresh = schedules.value.find((s) => s.id === c.schedule.id);
  confirming.value = fresh ? { ...c, schedule: fresh } : null;
});

const scheduleDialog = ref<{ schedule: Schedule | null } | null>(null);
function openSchedule(schedule: Schedule | null = null) { scheduleDialog.value = { schedule }; router.reload({ only: ['pickers'] }); }

function reopenSchedule() {
  const id = scheduleDialog.value?.schedule?.id;
  scheduleDialog.value = null;
  const fresh = schedules.value.find((s) => s.id === id);
  if (fresh) nextTick(() => { scheduleDialog.value = { schedule: fresh }; });
}

// --- janelas ---
const windowDialog = ref<{ window: ChangeWindow | null; notice?: string } | null>(null);
const removeWindow = useAction('window-remove');
const windowConfirm = ref<ChangeWindow | null>(null);
const windowError = computed(() => removeWindow.errors.value.window ?? removeWindow.errors.value.revision ?? '');
function reopenWindow(id: string, notice: string) { windowDialog.value = null; const fresh = windows.value.find((w) => w.id === id); if (fresh) nextTick(() => { windowDialog.value = { window: fresh, notice }; }); }
</script>

<template>
  <AppLayout title="Agendamentos" :user="user" :server-state="serverState">
    <div class="alerts-screen" data-screen-label="Agendamentos">
      <nav class="w4-tabs" aria-label="Seções de agendamentos">
        <Link v-for="t in TABS" :key="t.key" class="w4-tab" :href="`${base}/schedules`" :data="t.key === 'agendas' ? {} : { tab: t.key }" :aria-current="tab === t.key ? 'page' : undefined">{{ t.label }}</Link>
      </nav>
      <p v-if="success" class="notice" data-tone="ok" role="status">{{ success }}</p>
      <p v-if="toggleError" class="notice" data-tone="err" role="alert">{{ toggleError }}</p>

      <!-- ===== Agendas ===== -->
      <section v-if="tab === 'agendas'" class="w4-card">
        <div class="w4-bar">
          <div class="chips" role="group" aria-label="Filtrar por tipo">
            <button class="chip" type="button" :aria-pressed="filters.kind === null" @click="nav({ kind: null, schedule: null })">Todas</button>
            <button v-for="(label, key) in { config: 'Configuração', facts: 'Fatos', policy_evaluation: 'Política', status: 'Status (legado)' }" :key="key" class="chip" type="button" :aria-pressed="filters.kind === key" @click="nav({ kind: key, schedule: null })">{{ label }}</button>
          </div>
          <div class="w4-bar-group">
            <Link class="ui-btn ui-btn-outline" :href="`${base}/status-schedules`" title="As agendas de status do AGENT têm tela própria">Agendas de status (legado)</Link>
            <button v-if="caps.admin" class="ui-btn ui-btn-primary" type="button" @click="openSchedule()"><svg width="14" height="14" viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="2.5" stroke-linecap="round" aria-hidden="true"><path d="M12 5v14M5 12h14" /></svg>Nova agenda</button>
          </div>
        </div>
        <div v-if="list.state === 'forbidden'" class="state" role="status"><strong>Sem permissão para ver as agendas</strong><span>O SERVER não liberou a leitura para a sua conta (sem vínculo ativo, ou organização suspensa).</span></div>
        <div v-else-if="list.state !== 'ready'" class="state state-error" role="alert"><strong>Não foi possível consultar as agendas</strong><span>O SERVER não respondeu ou devolveu uma resposta inesperada. A lista não é mostrada como vazia.</span><button class="ui-btn ui-btn-outline" type="button" @click="router.reload()">Tentar novamente</button></div>
        <div v-else-if="schedules.length === 0" class="state"><strong>{{ filters.kind ? 'Nenhuma agenda deste tipo' : 'Nenhuma agenda' }}</strong><span>{{ filters.kind ? 'Escolha “Todas” para ver as demais.' : 'Sem agenda, nada roda sozinho: as coletas só acontecem quando alguém as pede.' }}</span></div>
        <div v-else class="grid-table sched-grid" role="table" aria-label="Agendas">
          <div class="row row-head" role="row"><span role="columnheader">Agenda</span><span role="columnheader">Tipo</span><span role="columnheader">Próxima</span><span role="columnheader">Situação</span><span role="columnheader">Ligada e ações</span></div>
          <div v-for="s in schedules" :key="s.id" class="row" role="row" :data-selected="selected === s.id || undefined">
            <span role="cell"><strong class="ellipsis" :title="s.name">{{ s.name }}</strong>
              <span class="v4-sub sched-sub"><span class="mono">{{ cadenceText(s.cadence) }}</span> · {{ targetText(s) }}</span>
              <span v-if="s.managed_by === 'policy'" class="v4-sub">gerida pela política: edite a política (pausar é permitido)</span>
              <span v-else-if="scheduleActions(s, caps.admin).readonly" class="v4-sub">somente leitura (agenda de status do AGENT)</span></span>
            <span role="cell">{{ KINDS[s.kind] ?? s.kind }}</span>
            <span role="cell" class="mono sched-next">{{ s.next_run_at_unix_seconds ? when(s.next_run_at_unix_seconds) : '—' }}<span v-if="s.next_run_at_unix_seconds" class="v4-sub">{{ ago(s.next_run_at_unix_seconds, now) }}</span></span>
            <span role="cell"><StatusPill v-bind="effectiveOf(s)" />
              <span v-if="s.authorization?.authorized_until_unix_seconds" class="v4-sub">{{ s.authorization.in_force ? 'autorizada até' : 'autorização venceu em' }} {{ when(s.authorization.authorized_until_unix_seconds) }}</span>
              <span v-if="s.authorization && s.authorization.in_force === false" class="v4-sub">não roda até ser renovada</span></span>
            <span role="cell" class="sched-actions">
              <label v-if="scheduleActions(s, caps.admin).pause || scheduleActions(s, caps.admin).resume" class="alert-switch" :title="s.state === 'active' ? 'Pausar a agenda' : 'Retomar a agenda'">
                <input type="checkbox" role="switch" class="switch-input" :checked="s.state === 'active'" :disabled="pause.form.processing" :aria-label="`${s.name}: ${s.state === 'active' ? 'ligada' : 'pausada'}`" @change="onToggle(s, $event)">
                <span class="switch-track" aria-hidden="true"></span>
              </label>
              <button v-if="scheduleActions(s, caps.admin).history" class="ui-btn ui-btn-outline w4-link-btn" type="button" :aria-pressed="selected === s.id" @click="nav({ schedule: selected === s.id ? null : s.id })">Histórico</button>
              <button v-if="scheduleActions(s, caps.admin).edit" class="ui-btn ui-btn-outline w4-link-btn" type="button" @click="openSchedule(s)">Editar</button>
              <button v-if="scheduleActions(s, caps.admin).run" class="ui-btn ui-btn-outline w4-link-btn" type="button" @click="ask('run', s)">{{ s.kind === 'policy_evaluation' ? 'Avaliar agora…' : 'Executar agora…' }}</button>
              <button v-if="scheduleActions(s, caps.admin).remove" class="ui-btn ui-btn-outline ui-btn-danger w4-link-btn" type="button" @click="ask('remove', s)">Remover…</button>
            </span>
          </div>
        </div>
        <div v-if="list.state === 'ready' && list.nextCursor" class="w4-foot"><span>{{ schedules.length }} agendas nesta página</span><nav class="foot-actions" aria-label="Paginação das agendas"><button class="page-btn" type="button" @click="nav({ cursor: list.nextCursor })">Mais ›</button></nav></div>
      </section>

      <section v-if="tab === 'agendas' && selected" class="w4-card" aria-labelledby="hist-title">
        <div class="w4-bar"><span id="hist-title" class="alert-card-title">Histórico de {{ selectedSchedule?.name ?? 'agenda' }}</span><button class="chip" type="button" @click="nav({ schedule: null })">Fechar</button></div>
        <div v-if="!executions || executions.state !== 'ready'" class="state state-error" role="alert"><strong>Não foi possível consultar as execuções</strong><span>O SERVER não respondeu. A lista não é mostrada como vazia.</span></div>
        <div v-else-if="executions.data.length === 0" class="state"><strong>Nenhuma execução ainda</strong><span>As execuções aparecem quando a agenda dispara ou alguém a executa agora.</span></div>
        <ul v-else class="exec-list">
          <li v-for="e in executions.data" :key="e.id" class="exec-row">
            <StatusPill v-bind="executionState(e.state)" />
            <span class="exec-main">{{ e.source === 'manual' ? 'Manual' : 'Agendada' }} · {{ when(e.scheduled_at_unix_seconds ?? e.recorded_at_unix_seconds) }}
              <template v-if="e.asset_id"> · <span class="mono">{{ e.asset_id }}</span></template>
              <template v-if="e.planned !== null"> · {{ e.done }}/{{ e.planned }} feitas{{ e.failed ? `, ${e.failed} com falha` : '' }}</template>
              <template v-if="e.result?.outcome"> · {{ { changed: 'mudou', unchanged: 'sem mudança', failed: 'falhou' }[e.result.outcome] ?? e.result.outcome }}</template>
              <template v-if="e.failure_code"> · <span class="mono">{{ e.failure_code }}</span></template>
              <template v-if="e.absorbed_slots"> · {{ e.absorbed_slots }} horários perdidos agrupados</template></span>
            <button v-if="caps.admin && selectedSchedule && cancellable(e)" class="ui-btn ui-btn-outline ui-btn-danger w4-link-btn" type="button" @click="ask('cancel', selectedSchedule, e)">Cancelar…</button>
          </li>
        </ul>
      </section>

      <!-- ===== Execuções do SERVER ===== -->
      <section v-if="tab === 'execucoes'" class="w4-card">
        <div class="w4-bar"><span class="alert-card-title">Execuções feitas pelo próprio SERVER</span>
          <div class="chips" role="group" aria-label="Filtrar por tipo"><button class="chip" type="button" :aria-pressed="filters.kind === null" @click="nav({ kind: null })">Todas</button><button class="chip" type="button" :aria-pressed="filters.kind === 'policy_evaluation'" @click="nav({ kind: 'policy_evaluation' })">Avaliação de política</button></div></div>
        <div v-if="list.state === 'forbidden'" class="state" role="status"><strong>Sem permissão</strong><span>O SERVER não liberou a leitura para a sua conta.</span></div>
        <div v-else-if="list.state !== 'ready'" class="state state-error" role="alert"><strong>Não foi possível consultar as execuções</strong><span>O SERVER não respondeu. A lista não é mostrada como vazia.</span><button class="ui-btn ui-btn-outline" type="button" @click="router.reload()">Tentar novamente</button></div>
        <div v-else-if="runs.length === 0" class="state"><strong>Nenhuma execução do SERVER</strong><span>Avaliações de política agendadas e a limpeza diária do histórico de status aparecem aqui, somente para leitura.</span></div>
        <ul v-else class="exec-list">
          <li v-for="e in runs" :key="e.id" class="exec-row">
            <StatusPill v-bind="executionState(e.state)" />
            <span class="exec-main">{{ KINDS[e.kind ?? ''] ?? e.kind }}{{ e.internal ? ' (interna, sem agenda)' : '' }} · {{ e.source === 'manual' ? 'manual' : 'agendada' }} · {{ when(e.scheduled_at_unix_seconds ?? e.recorded_at_unix_seconds) }}
              · {{ e.done }}/{{ e.planned }}{{ e.failed ? `, ${e.failed} com falha` : '' }}<template v-if="e.failure_code"> · <span class="mono">{{ e.failure_code }}</span></template></span>
          </li>
        </ul>
        <div v-if="list.state === 'ready' && list.nextCursor" class="w4-foot"><span>{{ runs.length }} execuções nesta página</span><nav class="foot-actions" aria-label="Paginação"><button class="page-btn" type="button" @click="nav({ cursor: list.nextCursor })">Mais antigas ›</button></nav></div>
      </section>

      <!-- ===== Janelas de mudança ===== -->
      <section v-if="tab === 'janelas'" class="w4-card">
        <div class="w4-bar"><span class="alert-card-title">Janelas de mudança</span>
          <button v-if="caps.admin" class="ui-btn ui-btn-primary" type="button" @click="windowDialog = { window: null }"><svg width="14" height="14" viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="2.5" stroke-linecap="round" aria-hidden="true"><path d="M12 5v14M5 12h14" /></svg>Nova janela</button></div>
        <p class="notice" role="status">Uma janela <strong>apenas sinaliza</strong>: uma mudança fora de qualquer janela do escopo levanta um alerta, mas nada é bloqueado. Dispositivo sem nenhuma janela ligada não tem o conceito (nunca é “fora”).</p>
        <div v-if="list.state === 'forbidden'" class="state" role="status"><strong>Sem permissão</strong><span>O SERVER não liberou a leitura para a sua conta.</span></div>
        <div v-else-if="list.state !== 'ready'" class="state state-error" role="alert"><strong>Não foi possível consultar as janelas</strong><span>O SERVER não respondeu. A lista não é mostrada como vazia.</span><button class="ui-btn ui-btn-outline" type="button" @click="router.reload()">Tentar novamente</button></div>
        <div v-else-if="windows.length === 0" class="state"><strong>Nenhuma janela de mudança</strong><span>Sem janelas, o SERVER não tem horário de referência e não sinaliza mudança fora do horário.</span></div>
        <ul v-else class="rule-list">
          <li v-for="w in windows" :key="w.id" class="rule-row">
            <div class="rule-main"><strong>{{ w.name }}</strong> <StatusPill :tone="w.enabled ? 'ok' : 'neutral'" :label="w.enabled ? 'Ligada' : 'Desligada'" />
              <div class="git-sub"><span class="mono">{{ w.cron }}</span> ({{ w.time_zone }}) por {{ durationText(w.duration_minutes) }} · {{ scopeText(w.scope) }}<template v-if="w.valid_until_unix_seconds"> · até {{ when(w.valid_until_unix_seconds) }}</template></div></div>
            <div v-if="caps.admin" class="v3-actions">
              <button class="ui-btn ui-btn-outline w4-link-btn" type="button" @click="windowDialog = { window: w }">Editar</button>
              <button class="ui-btn ui-btn-outline ui-btn-danger w4-link-btn" type="button" @click="removeWindow.form.clearErrors(); windowConfirm = w">Remover…</button>
            </div>
          </li>
        </ul>
        <div v-if="list.state === 'ready' && list.nextCursor" class="w4-foot"><span>{{ windows.length }} janelas nesta página</span><nav class="foot-actions" aria-label="Paginação"><button class="page-btn" type="button" @click="nav({ cursor: list.nextCursor })">Mais ›</button></nav></div>
      </section>
    </div>

    <ScheduleDialog v-if="scheduleDialog" :organization-id="organizationId" :pickers="pickers" :schedule="scheduleDialog.schedule" @close="scheduleDialog = null" @stale="reopenSchedule" />
    <ChangeWindowDialog v-if="windowDialog" :organization-id="organizationId" :window="windowDialog.window" :notice="windowDialog.notice" @close="windowDialog = null" @stale="(m) => windowDialog?.window && reopenWindow(windowDialog.window.id, m)" />

    <OperationConfirm v-if="confirming" :title="{ resume: 'Retomar a agenda', run: confirming.schedule.kind === 'policy_evaluation' ? 'Avaliar agora' : 'Executar agora', remove: 'Remover a agenda', cancel: 'Cancelar a execução' }[confirming.kind]" :subtitle="confirming.schedule.name"
      :danger="confirming.kind === 'remove' || confirming.kind === 'cancel'" :busy="confirmBusy" :error="confirmError" :confirm-label="{ resume: 'Retomar', run: confirming.schedule.kind === 'policy_evaluation' ? 'Avaliar agora' : 'Executar agora', remove: 'Remover agenda', cancel: 'Cancelar execução' }[confirming.kind]"
      :busy-label="{ resume: 'Retomando…', run: 'Pedindo…', remove: 'Removendo…', cancel: 'Cancelando…' }[confirming.kind]" @confirm="confirmNow" @close="confirming = null">
      <template v-if="confirming.kind === 'run'">
        <p v-if="confirming.schedule.kind === 'policy_evaluation'" class="wide">O SERVER reavalia {{ targetText(confirming.schedule) }} <strong>agora</strong>, com dados já guardados: não toca em equipamento. Não renova a autorização da agenda.</p>
        <p v-else class="wide">O SERVER cria <strong>uma coleta por dispositivo</strong> do alvo ({{ targetText(confirming.schedule) }}) neste instante, em seu nome e sob a sua permissão de coleta. Isso opera equipamento; dispositivos com coleta em aberto ficam de fora. Não se desfaz pela tela, só dá para cancelar as coletas em curso.</p>
      </template>
      <template v-else-if="confirming.kind === 'resume'">
        <p class="wide">A agenda volta a rodar nos próximos horários.{{ confirming.schedule.effective_state === 'authorization_expired' ? ' A autorização dela venceu: retomar registra uma NOVA autorização sua, pela validade abaixo.' : ' Se informar uma validade, ela vira uma nova autorização sua; em branco mantém a atual.' }}</p>
        <div class="field wide">
          <label for="resume-days">Nova validade da autorização</label>
          <span class="ui-select"><select id="resume-days" v-model.number="renewDays" class="ui-input"><option v-if="confirming.schedule.effective_state !== 'authorization_expired'" :value="null">Manter a atual</option><option v-for="d in AUTH_DAYS" :key="d" :value="d">{{ d }} {{ d === 1 ? 'dia' : 'dias' }}</option></select></span>
        </div>
      </template>
      <p v-else-if="confirming.kind === 'remove'" class="wide">A agenda para de rodar e <strong>a remoção é final</strong>: o identificador nunca é reaproveitado, mas o histórico de execuções continua. Um AGENT que esteja offline pode ainda executar a revisão que já tem até reconectar; o SERVER só adota o que venceu antes da remoção.</p>
      <p v-else class="wide">Se a execução ainda não começou, ela é cancelada na hora; se está em curso, o cancelamento é <strong>pedido</strong> e o AGENT ou o SERVER confirma entre etapas (nada é morto à força). Nada já recebido é apagado.</p>
    </OperationConfirm>

    <OperationConfirm v-if="windowConfirm" title="Remover a janela" :subtitle="windowConfirm.name" danger :busy="removeWindow.form.processing" :error="windowError" confirm-label="Remover janela" busy-label="Removendo…"
      @confirm="removeWindow.run('delete', `${base}/change-windows/${encodeURIComponent(windowConfirm.id)}`, { id: windowConfirm.id, revision: windowConfirm.revision, confirm: true }, () => { windowConfirm = null })" @close="windowConfirm = null">
      <p class="wide">A janela deixa de valer e a remoção é final (o histórico dela continua). Se era a única que cobria um dispositivo, ele volta a não ter o conceito de janela.</p>
    </OperationConfirm>
  </AppLayout>
</template>
