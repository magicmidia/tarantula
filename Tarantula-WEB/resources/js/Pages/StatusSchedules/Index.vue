<script setup lang="ts">
import { computed, ref } from 'vue';
import { router, useForm } from '@inertiajs/vue3';
import AppLayout from '../../Components/AppLayout.vue';
import Dropdown from '../../Components/Dropdown.vue';
import FieldError from '../../Components/FieldError.vue';
import ModalDialog from '../../Components/ModalDialog.vue';
import StatusPill from '../../Components/StatusPill.vue';
import { forgetIdempotencyKey, idempotencyKey } from '../../lib/idempotency';
import { useNavigating } from '../../lib/navigating';

type User = { id: string; username: string; display_name: string; is_global_administrator: boolean };
type Agent = { agent_instance_id: string; last_seen_at_unix_seconds: number | null };
type Asset = { id: string; hostname: string; display_name: string; management_ip: string | null; status: string };
type Schedule = {
  schedule_id: string; agent_instance_id: string; asset_id: string; revision: number; port: number;
  interval_seconds: number; next_due_at_unix_seconds: number; expires_at_unix_seconds: number;
  timeout_millis: number; status: 'active' | 'revoked';
};
const props = defineProps<{
  user: User | null; organizationId: string; agents: Agent[]; agentsTruncated?: boolean; schedules: Schedule[]; schedulesTruncated?: boolean; assets: Asset[];
  assetQuery: string; assetNextCursor: string | null; serverState: 'ready' | 'unavailable'; success?: string | null;
}>();

const formOpen = ref(false);
const editing = ref<Schedule | null>(null);
const assetSearch = ref(props.assetQuery);
const loading = useNavigating();
const form = useForm({
  agent_instance_id: '', asset_id: '', port: '', interval_seconds: '', next_due_at: '', expires_at: '',
  timeout_millis: '', revision: 1, idempotency_key: window.crypto.randomUUID() as string,
});
const errors = computed(() => form.errors as Record<string, string>);
/** Aponta o campo para o erro dele (aria-describedby), quando existe. */
const described = (...keys: string[]) => keys.map((key) => (errors.value[key] ? `schedule-${key}-error` : '')).filter(Boolean).join(' ') || undefined;
const assetById = computed(() => new Map(props.assets.map((asset) => [asset.id, asset])));
const base = computed(() => `/organizations/${encodeURIComponent(props.organizationId)}/status-schedules`);

function startCreate() {
  editing.value = null;
  form.reset();
  form.clearErrors();
  form.revision = 1;
  form.idempotency_key = window.crypto.randomUUID();
  formOpen.value = true;
}

function startEdit(schedule: Schedule) {
  editing.value = schedule;
  form.agent_instance_id = schedule.agent_instance_id;
  form.asset_id = schedule.asset_id;
  form.port = String(schedule.port);
  form.interval_seconds = String(schedule.interval_seconds);
  form.next_due_at = formatLocalDateTime(schedule.next_due_at_unix_seconds);
  form.expires_at = formatLocalDateTime(schedule.expires_at_unix_seconds);
  form.timeout_millis = String(schedule.timeout_millis);
  form.revision = schedule.revision;
  form.idempotency_key = window.crypto.randomUUID();
  form.clearErrors();
  formOpen.value = true;
}
function closeForm() { formOpen.value = false; editing.value = null; form.clearErrors(); }

function formatLocalDateTime(unixSeconds: number): string {
  const date = new Date(unixSeconds * 1000);
  const pad = (value: number) => String(value).padStart(2, '0');
  return `${date.getFullYear()}-${pad(date.getMonth() + 1)}-${pad(date.getDate())}T${pad(date.getHours())}:${pad(date.getMinutes())}`;
}

async function submit() {
  const nextDue = Math.floor(new Date(form.next_due_at).getTime() / 1000);
  const expires = Math.floor(new Date(form.expires_at).getTime() / 1000);
  if (!Number.isFinite(nextDue) || !Number.isFinite(expires) || expires <= nextDue) {
    form.setError('expires_at', 'A expiração deve ser posterior à primeira verificação.');
    return;
  }
  const payload = {
    agent_instance_id: form.agent_instance_id,
    asset_id: form.asset_id,
    port: Number(form.port),
    interval_seconds: Number(form.interval_seconds),
    next_due_at_unix_seconds: nextDue,
    expires_at_unix_seconds: expires,
    timeout_millis: Number(form.timeout_millis),
    revision: form.revision,
    idempotency_key: form.idempotency_key,
  };
  // Chave derivada do conteúdo: repetir após resultado incerto reaproveita; alterar a agenda gera outra.
  const scope = `schedule:${editing.value?.schedule_id ?? 'new'}`;
  const { idempotency_key: _key, ...content } = payload;
  payload.idempotency_key = await idempotencyKey(scope, content);
  const options = { preserveScroll: true, onSuccess: () => {
    forgetIdempotencyKey(scope);
    formOpen.value = false;
    editing.value = null;
    form.reset();
    form.idempotency_key = window.crypto.randomUUID();
  } };
  if (editing.value) form.transform(() => payload).patch(`${base.value}/${encodeURIComponent(editing.value.schedule_id)}`, options);
  else form.transform(() => payload).post(base.value, options);
}

function revoke(schedule: Schedule) {
  if (!window.confirm(`Revogar a agenda ${schedule.schedule_id}? A alteração só será aplicada ao AGENT após sincronização mTLS.`)) return;
  router.delete(`${base.value}/${encodeURIComponent(schedule.schedule_id)}`, {
    data: { revision: schedule.revision, idempotency_key: window.crypto.randomUUID() },
    preserveScroll: true,
  });
}

function searchAssets() {
  router.get(base.value, { asset_q: assetSearch.value.trim() }, { preserveState: true, preserveScroll: true, replace: true });
}

function formatTime(unixSeconds: number): string {
  return new Intl.DateTimeFormat('pt-BR', { dateStyle: 'short', timeStyle: 'short' }).format(new Date(unixSeconds * 1000));
}

function agentLastSeen(agent: Agent): string {
  return agent.last_seen_at_unix_seconds === null ? 'Sem conexão registrada' : `Visto ${formatTime(agent.last_seen_at_unix_seconds)}`;
}
</script>

<template>
  <AppLayout title="Agendamentos" :user="user" :server-state="serverState">
    <div class="screen">
      <form class="toolbar" role="search" @submit.prevent="searchAssets">
        <label class="search">
          <svg width="16" height="16" viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="1.75" stroke-linecap="round" aria-hidden="true"><circle cx="11" cy="11" r="7" /><path d="M20 20l-3.5-3.5" /></svg>
          <span class="sr-only">Localizar dispositivo para nova agenda</span>
          <input v-model="assetSearch" type="search" maxlength="128" placeholder="Localizar dispositivo para nova agenda (hostname, IP, fabricante…)">
        </label>
        <span class="spacer"></span>
        <button v-if="serverState === 'ready'" class="ui-btn ui-btn-primary" type="button" @click="startCreate">
          <svg width="14" height="14" viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="2.5" stroke-linecap="round" aria-hidden="true"><path d="M12 5v14M5 12h14" /></svg>Nova agenda
        </button>
        <button class="sr-only" type="submit">Buscar</button>
      </form>

      <p v-if="success" class="notice" data-tone="ok" role="status">{{ success }}</p>
      <p v-if="agentsTruncated" class="notice" data-tone="warn" role="status">Há mais agentes no SERVER do que esta tela carrega ({{ agents.length }} exibidos). A lista de agentes está incompleta: um agente ausente aqui pode existir.</p>
      <p v-if="schedulesTruncated" class="notice" data-tone="warn" role="status">Há mais agendas no SERVER do que esta tela carrega ({{ schedules.length }} exibidas). A lista está incompleta: não use a ausência de uma agenda aqui como prova de que ela não existe.</p>
      <p class="notice">A sonda mede apenas a conexão TCP ao IP de gerenciamento e à porta configurada; não autentica no dispositivo nem executa comandos. O estado “Ativa” representa a autorização central e a entrega configurada, não a execução contínua do scheduler local do AGENT nesta versão.</p>

      <div class="list-card" :aria-busy="loading">
        <div v-if="serverState === 'unavailable'" class="state state-error" role="alert">
          <strong>Não foi possível consultar o SERVER.</strong>
          <span>Agendas, agentes e dispositivos podem estar desatualizados. Nenhuma alteração foi declarada como concluída.</span>
          <button class="ui-btn ui-btn-outline" type="button" @click="router.reload()">Tentar novamente</button>
        </div>
        <div v-else-if="schedules.length === 0" class="state">
          <strong>Nenhuma agenda de status</strong>
          <span>Localize um dispositivo com IP de gerenciamento e selecione um AGENT ativo para programar verificações TCP autorizadas. As agendas persistem no SERVER e sincronizam com o AGENT em mTLS.</span>
        </div>
        <div v-else class="grid-table schedule-grid" role="table" aria-label="Agendas de status">
          <div class="row row-head" role="row">
            <span role="columnheader">Dispositivo / agenda</span><span role="columnheader">AGENT</span><span role="columnheader">Sonda</span><span role="columnheader">Próxima / expiração</span><span role="columnheader">Estado</span><span role="columnheader"><span class="sr-only">Ações</span></span>
          </div>
          <div v-for="schedule in schedules" :key="schedule.schedule_id" class="row" role="row">
            <span class="device-copy" role="cell">
              <span class="person-name">{{ assetById.get(schedule.asset_id)?.display_name || assetById.get(schedule.asset_id)?.hostname || schedule.asset_id }}</span>
              <span class="device-sub"><span class="mono">{{ assetById.get(schedule.asset_id)?.management_ip || 'IP gerido pelo SERVER' }}</span> · r{{ schedule.revision }}</span>
              <span class="device-sub mono">{{ schedule.schedule_id }}</span>
            </span>
            <span class="mono ellipsis" role="cell" :title="schedule.agent_instance_id"><span class="only-mobile">AGENT </span>{{ schedule.agent_instance_id }}</span>
            <span role="cell"><span class="mono strong">TCP/{{ schedule.port }}</span><span class="device-sub mono">cada {{ schedule.interval_seconds }}s · timeout {{ schedule.timeout_millis }}ms</span></span>
            <span role="cell">{{ formatTime(schedule.next_due_at_unix_seconds) }}<span class="device-sub">expira {{ formatTime(schedule.expires_at_unix_seconds) }}</span></span>
            <span role="cell"><StatusPill :tone="schedule.status === 'active' ? 'ok' : 'neutral'" :label="schedule.status === 'active' ? 'Ativa' : 'Revogada'" /></span>
            <span class="c-menu" role="cell">
              <Dropdown :label="`Ações da agenda ${schedule.schedule_id}`" menu>
                <template #default="{ close }">
                  <button class="menu-item" type="button" role="menuitem" @click="close(); startEdit(schedule)">{{ schedule.status === 'revoked' ? 'Reativar com nova revisão' : 'Editar agenda' }}</button>
                  <button v-if="schedule.status === 'active'" class="menu-item" type="button" role="menuitem" data-danger @click="close(); revoke(schedule)">Revogar agenda</button>
                </template>
              </Dropdown>
            </span>
          </div>
        </div>
      </div>
    </div>

    <ModalDialog v-if="formOpen && serverState === 'ready'" :title="editing ? 'Editar agenda' : 'Nova agenda TCP'" subtitle="O SERVER valida novamente o dispositivo e o vínculo do AGENT antes de gravar." @close="closeForm">
      <form @submit.prevent="submit">
        <div class="dlg-body">
          <div class="field">
            <label for="schedule-agent">AGENT vinculado</label>
            <span class="ui-select"><select id="schedule-agent" v-model="form.agent_instance_id" class="ui-input" required :aria-invalid="Boolean(errors.agent_instance_id)" :aria-describedby="described('agent_instance_id')">
              <option value="" disabled>Selecione um AGENT ativo</option>
              <option v-for="agent in agents" :key="agent.agent_instance_id" :value="agent.agent_instance_id">{{ agent.agent_instance_id }} · {{ agentLastSeen(agent) }}</option>
            </select></span>
            <FieldError id="schedule-agent_instance_id-error" :message="errors.agent_instance_id" />
            <p v-if="agents.length === 0" class="field-hint">Nenhum AGENT ativo está vinculado. Atribua um vínculo antes de criar agendas.</p>
          </div>
          <div class="field">
            <label for="schedule-asset">Dispositivo e endpoint de gestão</label>
            <span class="ui-select"><select id="schedule-asset" v-model="form.asset_id" class="ui-input" required :aria-invalid="Boolean(errors.asset_id)" :aria-describedby="described('asset_id')">
              <option value="" disabled>Selecione um dispositivo localizado pela busca</option>
              <option v-for="asset in assets" :key="asset.id" :value="asset.id" :disabled="asset.status === 'decommissioned' || !asset.management_ip">{{ asset.display_name }} · {{ asset.management_ip || 'sem IP de gestão' }} · {{ asset.id }}</option>
            </select></span>
            <FieldError id="schedule-asset_id-error" :message="errors.asset_id" />
            <p class="field-hint">{{ assets.length }} dispositivos nesta busca.<template v-if="assetNextCursor"> Há mais; refine a busca por hostname ou IP.</template></p>
          </div>
          <div class="field"><label for="schedule-port">Porta TCP</label><input id="schedule-port" v-model="form.port" class="ui-input mono" type="number" required :aria-invalid="Boolean(errors.port)" :aria-describedby="described('port')"><FieldError id="schedule-port-error" :message="errors.port" /></div>
          <div class="field"><label for="schedule-interval">Intervalo (segundos)</label><input id="schedule-interval" v-model="form.interval_seconds" class="ui-input mono" type="number" required :aria-invalid="Boolean(errors.interval_seconds)" :aria-describedby="described('interval_seconds')"><FieldError id="schedule-interval_seconds-error" :message="errors.interval_seconds" /></div>
          <div class="field"><label for="schedule-timeout">Timeout (ms)</label><input id="schedule-timeout" v-model="form.timeout_millis" class="ui-input mono" type="number" required :aria-invalid="Boolean(errors.timeout_millis)" :aria-describedby="described('timeout_millis')"><FieldError id="schedule-timeout_millis-error" :message="errors.timeout_millis" /></div>
          <div class="field"><label for="schedule-next">Primeira verificação</label><input id="schedule-next" v-model="form.next_due_at" class="ui-input" type="datetime-local" required :aria-invalid="Boolean(errors.next_due_at || errors.next_due_at_unix_seconds)" :aria-describedby="described('next_due_at', 'next_due_at_unix_seconds')"><FieldError id="schedule-next_due_at-error" :message="errors.next_due_at" /><FieldError id="schedule-next_due_at_unix_seconds-error" :message="errors.next_due_at_unix_seconds" /></div>
          <div class="field">
            <label for="schedule-expires">Expira em</label>
            <input id="schedule-expires" v-model="form.expires_at" class="ui-input" type="datetime-local" required :aria-invalid="Boolean(errors.expires_at || errors.expires_at_unix_seconds)" :aria-describedby="described('expires_at', 'expires_at_unix_seconds')">
            <FieldError id="schedule-expires_at-error" :message="errors.expires_at" />
            <FieldError id="schedule-expires_at_unix_seconds-error" :message="errors.expires_at_unix_seconds" />
          </div>
          <p v-if="agents.length === 0" class="field-hint wide">A agenda não pode ser enviada até existir um vínculo ativo de AGENT.</p>
          <p v-if="errors.schedule" class="notice wide" data-tone="err" role="alert">{{ errors.schedule }}</p>
        </div>
        <div class="dlg-foot">
          <span v-if="editing" class="field-hint">r{{ editing.revision }} · {{ editing.status === 'revoked' ? 'revogada' : 'ativa' }}</span><span v-else></span>
          <div class="dlg-actions">
            <button class="ui-btn ui-btn-outline ui-btn-lg" type="button" @click="closeForm">Cancelar</button>
            <button class="ui-btn ui-btn-primary ui-btn-lg" type="submit" :disabled="form.processing || agents.length === 0">{{ form.processing ? 'Aguardando confirmação do SERVER…' : editing ? 'Salvar e ativar nova revisão' : 'Criar agenda' }}</button>
          </div>
        </div>
      </form>
    </ModalDialog>
  </AppLayout>
</template>
