<script setup lang="ts">
import { computed, onBeforeUnmount, onMounted, ref, useId } from 'vue';
import ModalDialog from '../ModalDialog.vue';
import ReauthInput from '../ReauthInput.vue';
import StatusPill from '../StatusPill.vue';
import { formatUnix } from '../../lib/activity';
import { problemText, type Failure } from '../../lib/compliance';
import { ORIGINS, POLL_MS, cancellable, isUncertain, shouldPoll, stateLabel, stateNote, stateTone } from '../../lib/changePreview';
import { callJson, mutate } from '../../lib/json';
import { reauthBody, reauthIssue, reauthLabel, reauthValid, useFactorOn } from '../../lib/reauth';

// Acompanhamento de uma mudança (04-T5/T13). A tela só repete o que o SERVER devolve: "sucesso" só em `completed`; `uncertain` nunca oferece
// "tentar de novo" (só decisão de administrador com TOTP); `prepared` com cancelamento pedido não é `cancelled`. Polling de 3 s só com a aba
// visível e pára em estado terminal ou `uncertain`.
type Change = {
  id: string; asset_id: string; origin: string; state: string; row_version: number; requested_by: string | null; authorized_by: string | null; code: string | null; closed_code: string | null;
  action_type: string | null; reason: string | null; offline_ok: boolean | null; partial_effect: boolean | null; reconciled: boolean | null; steps_count: number;
  authorized_until_unix_seconds: number | null; started_at_unix_seconds: number | null; cancel_requested_at_unix_seconds: number | null; created_at_unix_seconds: number | null;
  steps: Record<string, unknown>[]; events: Record<string, unknown>[];
};
const props = defineProps<{ organizationId: string; changeId: string; canCancel: boolean; canResolve: boolean; totpKnownRequired?: boolean | null }>();
const emit = defineEmits<{ changed: [state: string] }>();

const id = useId();
const base = computed(() => `/organizations/${encodeURIComponent(props.organizationId)}/compliance/api/changes/${encodeURIComponent(props.changeId)}`);
const change = ref<Change | null>(null);
const failure = ref<Failure | null>(null);
const loading = ref(true);
const busy = ref(false);
const message = ref<string | null>(null);
let timer: ReturnType<typeof setTimeout> | null = null;
let gone = false;

async function load() {
  const reply = await callJson<Change>('GET', base.value);
  loading.value = false;
  if (gone) return;
  if (reply.ok) { failure.value = null; if (change.value?.state !== reply.data.state) emit('changed', reply.data.state); change.value = reply.data; } else failure.value = reply;
  schedule();
}
function schedule() {
  if (timer) clearTimeout(timer);
  timer = null;
  const state = change.value?.state;
  // Sem leitura válida o polling também pára (nada de martelar o SERVER): a pessoa recarrega.
  if (state && !gone && shouldPoll(state, document.visibilityState === 'visible')) timer = setTimeout(load, POLL_MS);
}
const onVisible = () => { if (document.visibilityState === 'visible') { if (timer) clearTimeout(timer); void load(); } else if (timer) { clearTimeout(timer); timer = null; } };
onMounted(() => { void load(); document.addEventListener('visibilitychange', onVisible); });
onBeforeUnmount(() => { gone = true; if (timer) clearTimeout(timer); document.removeEventListener('visibilitychange', onVisible); });

async function cancel() {
  if (!change.value || busy.value) return;
  busy.value = true; message.value = null;
  const reply = await callJson<{ state: string; cancel?: string }>('POST', `${base.value}/cancel`, { row_version: change.value.row_version });
  busy.value = false;
  if (reply.ok) message.value = reply.data.cancel === 'requested' ? 'Cancelamento solicitado: o AGENT já recebeu a mudança, e ela só fecha com a prova de que nada foi escrito.' : 'Mudança cancelada antes de escrever.';
  else failure.value = reply;
  await load();
}

// Resolução de `uncertain`: só administrador, TOTP sempre; sem "tentar de novo".
const resolving = ref(false);
const decision = ref<'completed' | 'failed'>('failed');
const note = ref('');
const factorOn = useFactorOn();
const totp = ref('');
const resolveError = ref<string | null>(null);
async function resolve() {
  if (!change.value) return;
  const trimmed = note.value.trim();
  if (trimmed.length < 3 || trimmed.length > 500) { resolveError.value = 'Informe a nota (de 3 a 500 caracteres) com o que você conferiu no equipamento.'; return; }
  if (!reauthValid(factorOn.value, totp.value)) { resolveError.value = reauthIssue(factorOn.value); return; }
  busy.value = true; resolveError.value = null;
  const reply = await mutate<{ state: string }>(`change-resolve:${change.value.id}`, 'POST', `${base.value}/resolve`, { row_version: change.value.row_version, decision: decision.value, note: trimmed, ...reauthBody(factorOn.value, totp.value) }).catch(() => null);
  busy.value = false;
  totp.value = '';
  if (reply?.ok) { resolving.value = false; note.value = ''; message.value = `Decisão registrada: ${stateLabel(reply.data.state)}.`; await load(); } else resolveError.value = reply ? problemText(reply) : 'Falha ao enviar.';
}

/** Valores escalares de um objeto do SERVER como `chave: valor` (comandos e eventos chegam como dado; sempre texto). */
function plain(item: Record<string, unknown>): string {
  return Object.entries(item).filter(([, v]) => ['string', 'number', 'boolean'].includes(typeof v) || (v && typeof v === 'object' && !Array.isArray(v))).map(([k, v]) => `${k}: ${typeof v === 'object' ? JSON.stringify(v).slice(0, 300) : String(v)}`).join(' · ').slice(0, 800);
}
const command = (step: Record<string, unknown>): string | null => (['command', 'rendered', 'rendered_command', 'text'].map((k) => step[k]).find((v) => typeof v === 'string') as string | undefined) ?? null;
const when = (s: number | null) => (s ? formatUnix(s) : '—');
</script>

<template>
  <section class="cmp-tracker" :aria-labelledby="`${id}-t`" aria-live="polite">
    <div v-if="loading" class="state" role="status"><strong>Carregando a mudança…</strong></div>
    <div v-else-if="!change" class="state state-error" role="alert">
      <strong>Não foi possível ler a mudança</strong>
      <span>{{ failure ? problemText(failure) : 'O SERVER não respondeu.' }} O acompanhamento parou: nenhum estado é presumido.</span>
      <button class="ui-btn ui-btn-outline" type="button" @click="loading = true; load()">Tentar novamente</button>
    </div>
    <template v-else>
      <div class="cmp-track-head">
        <h3 :id="`${id}-t`" class="panel-title">Mudança <span class="mono">{{ change.id }}</span></h3>
        <StatusPill :tone="stateTone(change.state)" :label="change.cancel_requested_at_unix_seconds && change.state === 'prepared' ? 'Preparada · cancelamento solicitado' : stateLabel(change.state)" />
        <StatusPill v-if="change.partial_effect" tone="warn" label="Efeito parcial" />
      </div>
      <p class="notice" :data-tone="change.state === 'completed' ? 'ok' : change.state === 'uncertain' || change.partial_effect ? 'warn' : change.state === 'failed' ? 'err' : undefined" :role="change.state === 'uncertain' || change.state === 'failed' ? 'alert' : 'status'">{{ stateNote(change) }}</p>
      <p v-if="failure" class="notice" data-tone="err" role="alert">{{ problemText(failure) }}</p>
      <p v-if="message" class="notice" data-tone="ok" role="status">{{ message }}</p>
      <dl class="cmp-facts">
        <div><dt>Origem</dt><dd>{{ ORIGINS[change.origin] ?? change.origin }}</dd></div>
        <div><dt>Ativo</dt><dd class="mono">{{ change.asset_id }}</dd></div>
        <div><dt>Passos</dt><dd>{{ change.steps_count }}</dd></div>
        <div><dt>Solicitada</dt><dd>{{ when(change.created_at_unix_seconds) }}</dd></div>
        <div v-if="change.authorized_until_unix_seconds"><dt>Autorização válida até</dt><dd>{{ when(change.authorized_until_unix_seconds) }}</dd></div>
        <div v-if="change.closed_code || change.code"><dt>Código</dt><dd class="mono">{{ change.closed_code ?? change.code }}</dd></div>
        <div v-if="change.reason"><dt>Motivo</dt><dd>{{ change.reason }}</dd></div>
      </dl>
      <div v-if="change.steps.length" class="cmp-steps">
        <h4 class="cmp-sub">Passos e comandos (renderizados pelo modelo; somente leitura)</h4>
        <ol><li v-for="(step, index) in change.steps" :key="index"><span v-if="command(step)" class="cmp-cmd mono">{{ command(step) }}</span><span class="field-hint mono">{{ plain(step) }}</span></li></ol>
      </div>
      <details v-if="change.events.length" class="cmp-events"><summary>Histórico de transições ({{ change.events.length }})</summary>
        <ol><li v-for="(event, index) in change.events" :key="index" class="mono">{{ plain(event) }}</li></ol>
      </details>
      <div class="cmp-track-actions">
        <button v-if="canCancel && cancellable(change)" class="ui-btn ui-btn-outline" type="button" :disabled="busy" @click="cancel">{{ change.state === 'prepared' ? 'Solicitar cancelamento' : 'Cancelar mudança' }}</button>
        <button v-if="isUncertain(change) && canResolve" class="ui-btn ui-btn-primary" type="button" @click="resolving = true; resolveError = null">Resolver mudança incerta</button>
        <p v-if="isUncertain(change) && !canResolve" class="field-hint">Só administradores da organização decidem uma mudança incerta, depois de conferir o equipamento.</p>
      </div>
    </template>

    <ModalDialog v-if="resolving && change" title="Resolver mudança incerta" subtitle="Decisão de administrador; confirme o estado real do equipamento antes." @close="resolving = false">
      <form @submit.prevent="resolve">
        <div class="dlg-body">
          <p class="notice wide" data-tone="warn">Não existe “tentar de novo”: nada executa outra vez. Confira a configuração do equipamento e registre o que encontrou. A decisão é auditada.</p>
          <fieldset class="field wide"><legend class="cmp-legend">O que aconteceu no equipamento</legend>
            <label class="cmp-radio"><input v-model="decision" type="radio" value="completed"> A mudança foi aplicada (concluída)</label>
            <label class="cmp-radio"><input v-model="decision" type="radio" value="failed"> A mudança não foi aplicada (falhou)</label>
          </fieldset>
          <div class="field wide"><label :for="`${id}-note`">Nota <span class="req" aria-hidden="true">*</span></label>
            <textarea :id="`${id}-note`" v-model="note" class="ui-input" rows="3" maxlength="500" required></textarea></div>
          <div class="field wide"><label :for="`${id}-totp`">{{ reauthLabel(factorOn) }} <span class="req" aria-hidden="true">*</span></label>
            <ReauthInput :id="`${id}-totp`" v-model="totp" :factor-on="factorOn" required /></div>
          <p v-if="resolveError" class="notice wide" data-tone="err" role="alert">{{ resolveError }}</p>
        </div>
        <div class="dlg-foot"><span></span><div class="dlg-actions">
          <button class="ui-btn ui-btn-outline ui-btn-lg" type="button" @click="resolving = false">Cancelar</button>
          <button class="ui-btn ui-btn-primary ui-btn-lg" type="submit" :disabled="busy">{{ busy ? 'Enviando…' : 'Registrar decisão' }}</button>
        </div></div>
      </form>
    </ModalDialog>
  </section>
</template>
