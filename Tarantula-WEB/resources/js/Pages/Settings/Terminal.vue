<script setup lang="ts">
import { router } from '@inertiajs/vue3';
import { computed, reactive, ref, watch } from 'vue';
import OperationConfirm from '../../Components/Assets/OperationConfirm.vue';
import ReauthInput from '../../Components/ReauthInput.vue';
import FieldError from '../../Components/FieldError.vue';
import SettingsLayout from '../../Components/SettingsLayout.vue';
import StatusPill from '../../Components/StatusPill.vue';
import { mutate } from '../../lib/json';
import { reauthIssue, reauthLabel, reauthValid, useFactorOn } from '../../lib/reauth';
import type { Failure } from '../../lib/compliance';
import { adminFieldError, adminProblemText, durationText, IDLE_RANGE, MAX_RANGE, secondsError, settingsBody, turnsOn, type TerminalSettings } from '../../lib/terminal/admin';

// Configurações > Terminal (05-T7/T9, DEC-022/024/038): interruptores de Telnet e de gravação da organização e os prazos da sessão. A WEB só adapta: quem
// pode (`terminal_policy.manage`), o TOTP ao LIGAR, a revisão e a chave de gravação da instalação são decisão do SERVER; permissão por papel aqui é só UX.
// Telnet e gravação vêm DESLIGADOS. Ligar pede confirmação com o risco dito por extenso e o código do autenticador (que vai só no corpo do pedido e é
// limpo ao enviar: nunca em URL, log nem armazenamento).
type User = { username: string; display_name: string; is_global_administrator: boolean };
const props = defineProps<{ user: User | null; serverState: 'ready' | 'unavailable'; organizationId: string; state: 'ready' | 'forbidden' | 'unavailable'; settings: TerminalSettings | null }>();

const current = ref<TerminalSettings | null>(props.settings);
const form = reactive({ telnet: props.settings?.telnet_enabled ?? false, recording: props.settings?.recording_enabled ?? false, idleMin: (props.settings?.idle_seconds ?? 600) / 60, maxMin: (props.settings?.max_seconds ?? 14400) / 60 });
const next = computed(() => ({ telnet_enabled: form.telnet, recording_enabled: form.recording, idle_seconds: Math.round(form.idleMin * 60), max_seconds: Math.round(form.maxMin * 60) }));
const turningOn = computed(() => (current.value ? turnsOn(current.value, next.value) : []));
const changed = computed(() => current.value !== null && Object.keys(settingsBody(current.value, next.value, '')).length > 0);
const idleError = computed(() => secondsError('Inatividade', form.idleMin, IDLE_RANGE));
const maxError = computed(() => secondsError('Duração máxima', form.maxMin, MAX_RANGE));
const recordingBlocked = computed(() => current.value?.recording_available === false && !(current.value?.recording_enabled ?? false));

// Depois de reler a página (revisão antiga no SERVER) a tela mostra o que o SERVER tem agora.
watch(() => props.settings, (fresh) => {
  if (!fresh) return;
  current.value = fresh;
  Object.assign(form, { telnet: fresh.telnet_enabled, recording: fresh.recording_enabled, idleMin: fresh.idle_seconds / 60, maxMin: fresh.max_seconds / 60 });
});

const confirming = ref(false);
const understood = ref(false);
const factorOn = useFactorOn();
const totp = ref('');
const busy = ref(false);
const failure = ref<Failure | null>(null);
const notice = ref<string | null>(null);
const localError = ref<string | null>(null);

const totpError = computed(() => localError.value ?? (failure.value ? adminFieldError(factorOn.value ? 'totp_code' : 'current_password', failure.value) : null));
const problem = computed(() => (failure.value ? adminProblemText(failure.value) : null));

function request() {
  failure.value = null;
  notice.value = null;
  localError.value = null;
  if (idleError.value || maxError.value || !current.value) return;
  totp.value = '';
  understood.value = false;
  if (turningOn.value.length > 0) confirming.value = true;
  else void save();
}

async function save() {
  const base = current.value;
  if (!base || busy.value) return;
  if (turningOn.value.length > 0 && (!understood.value || !reauthValid(factorOn.value, totp.value))) {
    localError.value = !understood.value ? 'Marque a confirmação para continuar.' : reauthIssue(factorOn.value);
    return;
  }
  localError.value = null;
  failure.value = null;
  busy.value = true;
  // O TOTP sai do campo ANTES do envio: o que fica na tela e no estado nunca o guarda (o corpo só vive durante a chamada).
  const code = totp.value;
  totp.value = '';
  const reply = await mutate<TerminalSettings>(`terminal-settings:${props.organizationId}`, 'PUT', `/organizations/${encodeURIComponent(props.organizationId)}/settings/terminal`, { ...settingsBody(base, next.value, code, factorOn.value), revision: base.revision });
  busy.value = false;
  if (reply.ok) {
    current.value = reply.data;
    Object.assign(form, { telnet: reply.data.telnet_enabled, recording: reply.data.recording_enabled, idleMin: reply.data.idle_seconds / 60, maxMin: reply.data.max_seconds / 60 });
    confirming.value = false;
    notice.value = 'Configuração gravada pelo SERVER e auditada.';
    return;
  }
  failure.value = reply;
  // Revisão antiga: o estado mudou no SERVER; relê a página (a tela nunca sobrescreve a mudança de outra pessoa).
  if (reply.state === 'refused' && reply.status === 412) { confirming.value = false; router.reload({ only: ['settings', 'state'] }); }
}

function close() { confirming.value = false; totp.value = ''; failure.value = null; localError.value = null; }
</script>

<template>
  <SettingsLayout active="terminal" subtitle="Terminal remoto" :user="user" :server-state="serverState">
    <div v-if="state === 'forbidden'" class="panel">
      <div class="state">
        <strong>Sem permissão para ver as configurações do terminal</strong>
        <span>Só administradores da organização e administradores globais leem e mudam as configurações do terminal. A decisão é do SERVER.</span>
      </div>
    </div>
    <div v-else-if="state === 'unavailable' || !current" class="panel">
      <div class="state state-error" role="alert">
        <strong>Não foi possível consultar as configurações do terminal</strong>
        <span>O SERVER não respondeu como esperado. Nada foi alterado.</span>
        <button class="ui-btn ui-btn-outline" type="button" @click="router.reload()">Tentar novamente</button>
      </div>
    </div>

    <template v-else>
      <form class="panel" aria-labelledby="t9-set-title" @submit.prevent="request">
        <div class="panel-head">
          <div>
            <h2 id="t9-set-title" class="panel-title">Terminal remoto da organização</h2>
            <p class="panel-desc">Sessão interativa de <strong>leitura</strong> pela WEB, por um AGENT. Telnet e gravação vêm <strong>desligados</strong>; ligar um deles pede o código do autenticador e fica auditado.</p>
          </div>
        </div>
        <p v-if="notice" class="notice" data-tone="ok" role="status">{{ notice }}</p>
        <p v-if="problem && !confirming" class="notice" data-tone="err" role="alert">{{ problem }}</p>

        <ul class="v3-list" aria-label="Interruptores do terminal">
          <li class="v3-item v3-switch">
            <div class="v3-item-title"><strong>Telnet no terminal</strong><span class="w4-note">Transporte legado <strong>sem cifra</strong>: usuário, senha e tudo o que aparece no terminal trafegam em texto claro. Desligado por padrão.</span></div>
            <span class="t9-switch-end">
              <StatusPill :tone="current.telnet_enabled ? 'warn' : 'neutral'" :label="current.telnet_enabled ? 'Ligado' : 'Desligado'" />
              <label class="switch-row"><span class="sr-only">Telnet no terminal</span><input v-model="form.telnet" class="switch-input" type="checkbox" role="switch"><span class="switch-track" aria-hidden="true"></span></label>
            </span>
          </li>
          <li class="v3-item v3-switch">
            <div class="v3-item-title"><strong>Gravar as sessões</strong>
              <span class="w4-note">Guarda a <strong>saída</strong> das sessões, cifrada (as teclas digitadas não). Desligado por padrão; vale para as sessões abertas depois de ligar.</span>
              <span v-if="recordingBlocked" class="w4-note" role="status">Esta instalação não tem a chave de gravação: a gravação não pode ser ligada.</span>
            </div>
            <span class="t9-switch-end">
              <StatusPill :tone="current.recording_enabled ? 'warn' : 'neutral'" :label="current.recording_enabled ? 'Ligada' : 'Desligada'" />
              <label class="switch-row" :data-disabled="recordingBlocked || undefined"><span class="sr-only">Gravar as sessões</span><input v-model="form.recording" class="switch-input" type="checkbox" role="switch" :disabled="recordingBlocked"><span class="switch-track" aria-hidden="true"></span></label>
            </span>
          </li>
        </ul>

        <div class="t9-limits">
          <div class="field">
            <label for="t9-idle">Encerrar por inatividade (minutos)</label>
            <input id="t9-idle" v-model.number="form.idleMin" class="ui-input" type="number" inputmode="numeric" :min="IDLE_RANGE.min / 60" :max="IDLE_RANGE.max / 60" step="1" :aria-invalid="idleError ? 'true' : undefined" aria-describedby="t9-idle-hint t9-idle-error">
            <p id="t9-idle-hint" class="field-hint">Só a entrada do usuário conta. Padrão: {{ durationText(IDLE_RANGE.max) }}; de 1 a 10 minutos (só pode ser reduzido).</p>
            <FieldError id="t9-idle-error" :message="idleError ?? undefined" />
          </div>
          <div class="field">
            <label for="t9-max">Duração máxima da sessão (minutos)</label>
            <input id="t9-max" v-model.number="form.maxMin" class="ui-input" type="number" inputmode="numeric" :min="MAX_RANGE.min / 60" :max="MAX_RANGE.max / 60" step="1" :aria-invalid="maxError ? 'true' : undefined" aria-describedby="t9-max-hint t9-max-error">
            <p id="t9-max-hint" class="field-hint">Padrão: {{ durationText(MAX_RANGE.max) }}; de 5 minutos a 4 horas (só pode ser reduzido). Nunca passa da validade da permissão.</p>
            <FieldError id="t9-max-error" :message="maxError ?? undefined" />
          </div>
        </div>

        <ul class="v4-rules" aria-label="O que estas configurações significam">
          <li>O Telnet no terminal só funciona com <strong>três chaves</strong>: esta, a do transporte da organização e a do dispositivo (aba Segurança do dispositivo). Ligar não concede permissão de abrir terminal: cada pessoa precisa de uma permissão explícita, com escopo e validade.</li>
          <li>Retenção: as <strong>gravações</strong> ficam 30 dias e o histórico de sessões 365 dias (valores provisórios da instalação, ainda não configuráveis por organização). A gravação <strong>não é sanitizada</strong>: o equipamento pode imprimir segredos.</li>
          <li>Esta versão do terminal é somente leitura: a leitura é declarada por um administrador por dispositivo (aba Terminal do dispositivo).</li>
        </ul>

        <div class="panel-actions">
          <p class="field-hint">Revisão {{ current.revision }}<template v-if="current.revision === 1"> (padrão: nunca gravada)</template></p>
          <button class="ui-btn ui-btn-primary ui-btn-lg" type="submit" :disabled="busy || !changed">{{ busy ? 'Gravando…' : turningOn.length > 0 ? 'Revisar e gravar…' : 'Gravar configurações' }}</button>
        </div>
      </form>
    </template>

    <OperationConfirm v-if="confirming" :title="turningOn.length === 2 ? 'Ligar o Telnet e a gravação' : turningOn[0] === 'telnet' ? 'Ligar o Telnet no terminal' : 'Ligar a gravação das sessões'" subtitle="Confirmação com o código do autenticador"
      confirm-label="Confirmar e ligar" busy-label="Gravando…" :busy="busy" danger :error="problem ?? undefined" @confirm="save" @close="close">
      <p v-if="turningOn.includes('telnet')" class="wide"><strong>Telnet não cifra.</strong> Usuário, senha e todo o conteúdo da sessão passam em texto claro pela rede: qualquer equipamento no caminho pode lê-los e alterá-los. Ligar aqui <strong>não basta</strong> para abrir terminal por Telnet (faltam a chave do transporte da organização e a do dispositivo) e <strong>não concede permissão</strong> a ninguém.</p>
      <p v-if="turningOn.includes('recording')" class="wide"><strong>A saída das sessões passa a ser gravada</strong> (cifrada; as teclas não). A gravação <strong>não é sanitizada</strong>: se o equipamento imprimir uma senha ou uma chave, ela fica guardada por 30 dias, e administradores podem baixá-la (cada download é auditado). Vale para as sessões abertas depois de ligar; as em andamento não mudam.</p>
      <label class="check wide"><input v-model="understood" type="checkbox"> Entendo o risco e quero ligar {{ turningOn.length === 2 ? 'o Telnet e a gravação' : turningOn[0] === 'telnet' ? 'o Telnet no terminal' : 'a gravação' }} nesta organização.</label>
      <div class="field wide">
        <label for="t9-totp">{{ factorOn ? 'Código do autenticador (6 dígitos)' : reauthLabel(factorOn) }}</label>
        <ReauthInput id="t9-totp" v-model="totp" :factor-on="factorOn" :aria-invalid="totpError ? 'true' : undefined" aria-describedby="t9-totp-error" />
        <FieldError id="t9-totp-error" :message="totpError ?? undefined" />
      </div>
    </OperationConfirm>
  </SettingsLayout>
</template>
