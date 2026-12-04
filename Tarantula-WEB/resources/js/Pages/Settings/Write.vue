<script setup lang="ts">
import { router } from '@inertiajs/vue3';
import { computed, reactive, ref, watch } from 'vue';
import OperationConfirm from '../../Components/Assets/OperationConfirm.vue';
import FieldError from '../../Components/FieldError.vue';
import ReauthInput from '../../Components/ReauthInput.vue';
import SettingsLayout from '../../Components/SettingsLayout.vue';
import StatusPill from '../../Components/StatusPill.vue';
import { formatUnix } from '../../lib/activity';
import type { Failure } from '../../lib/compliance';
import { callJson } from '../../lib/json';
import { reauthIssue, reauthLabel, reauthValid, useFactorOn } from '../../lib/reauth';
import {
  ceilingError, changed, durationText, formOf, needsProof, ORIGIN_LABEL, policyBody, revocable, revokeResultText, REVOKED_LABEL, STATE_LABEL, TYPE_LABEL, TYPES, writeFieldError, writeProblemText,
  type PolicyForm, type Revoked, type WriteAuthorization, type WritePolicy,
} from '../../lib/write';

// Configurações > Escrita (04-T7, DEC-020/035): política de escrita offline da organização e autorizações de escrita emitidas pelo SERVER. A WEB só adapta:
// quem pode (`write_policy.manage`, `change.manage`), a prova fresca (código com o fator ligado, senha com ele desligado), o teto e a revogação são decisão
// do SERVER; papel aqui é só UX. A escrita offline vem DESLIGADA. A prova vai só no corpo do pedido e é limpa ao enviar: nunca em URL, log nem armazenamento.
type User = { username: string; display_name: string; is_global_administrator: boolean };
type Panel<T> = { state: 'ready' | 'forbidden' | 'not_found' | 'busy' | 'unavailable'; data: T };
const props = defineProps<{
  user: User | null; serverState: 'ready' | 'unavailable'; organizationId: string; policy: Panel<WritePolicy | null>;
  authorizations: Panel<WriteAuthorization[]> & { nextCursor: string | null }; filter: string | null;
}>();

const base = computed(() => `/organizations/${encodeURIComponent(props.organizationId)}`);
const current = ref<WritePolicy | null>(props.policy.data);
const form = reactive<PolicyForm>(props.policy.data ? formOf(props.policy.data) : { enabled: false, ceilings: { manual: '', restore: '', remediation: '' } });
const max = computed(() => current.value?.max_ceiling_seconds ?? 604800);
const errorOf = (type: (typeof TYPES)[number]) => ceilingError(TYPE_LABEL[type], form.ceilings[type], max.value);
const dirty = computed(() => current.value !== null && changed(current.value, form));
const proofNeeded = computed(() => current.value !== null && needsProof(current.value, form));

// Depois de reler a página (revisão antiga no SERVER) a tela mostra o que o SERVER tem agora.
watch(() => props.policy.data, (fresh) => {
  if (!fresh) return;
  current.value = fresh;
  Object.assign(form, formOf(fresh));
});

const factorOn = useFactorOn();
const confirming = ref(false);
const proof = ref('');
const busy = ref(false);
const failure = ref<Failure | null>(null);
const notice = ref<string | null>(null);
const localError = ref<string | null>(null);
const proofError = computed(() => localError.value ?? (failure.value ? writeFieldError(factorOn.value ? 'totp_code' : 'current_password', failure.value) : null));
const problem = computed(() => (failure.value ? writeProblemText(failure.value) : null));

function request() {
  failure.value = null;
  notice.value = null;
  localError.value = null;
  if (!current.value || TYPES.some((type) => errorOf(type))) return;
  proof.value = '';
  if (proofNeeded.value) confirming.value = true;
  else void save();
}

async function save() {
  const base0 = current.value;
  if (!base0 || busy.value) return;
  if (proofNeeded.value && !reauthValid(factorOn.value, proof.value)) { localError.value = reauthIssue(factorOn.value); return; }
  localError.value = null;
  failure.value = null;
  busy.value = true;
  // A prova sai do campo ANTES do envio: o que fica na tela e no estado nunca a guarda (o corpo só vive durante a chamada).
  const code = proof.value;
  proof.value = '';
  const reply = await callJson<WritePolicy>('PUT', `${base.value}/settings/write`, policyBody(base0, form, code, factorOn.value));
  busy.value = false;
  if (reply.ok) {
    current.value = reply.data;
    Object.assign(form, formOf(reply.data));
    confirming.value = false;
    notice.value = 'Política gravada pelo SERVER e auditada.';
    return;
  }
  failure.value = reply;
  // Revisão antiga: o estado mudou no SERVER; relê a página (a tela nunca sobrescreve a mudança de outra pessoa).
  if (reply.state === 'refused' && reply.status === 412) { confirming.value = false; router.reload({ only: ['policy', 'authorizations'] }); }
}

function close() { confirming.value = false; proof.value = ''; failure.value = null; localError.value = null; }

// --- autorizações ---
const FILTERS: { key: string | null; label: string }[] = [{ key: null, label: 'Todas' }, { key: 'issued', label: 'Ativas' }, { key: 'used', label: 'Usadas' }, { key: 'expired', label: 'Expiradas' }, { key: 'revoked', label: 'Revogadas' }];
function nav(patch: Record<string, string | null>) {
  const query = Object.fromEntries(Object.entries({ state: props.filter, ...patch }).filter(([, v]) => v)) as Record<string, string>;
  router.get(`${base.value}/settings/write`, query, { preserveScroll: true, preserveState: true });
}
const when = (seconds: number) => formatUnix(seconds);
const revoking = ref<WriteAuthorization | null>(null);
const revokeBusy = ref(false);
const revokeFailure = ref<Failure | null>(null);
const revokeNotice = ref<string | null>(null);
const revokeProblem = computed(() => (revokeFailure.value ? writeProblemText(revokeFailure.value) : null));

async function revoke() {
  const target = revoking.value;
  if (!target || revokeBusy.value) return;
  revokeBusy.value = true;
  revokeFailure.value = null;
  const reply = await callJson<Revoked>('POST', `${base.value}/write-authorizations/${encodeURIComponent(target.id)}/revoke`, { revision: target.row_version });
  revokeBusy.value = false;
  if (reply.ok) { revoking.value = null; revokeNotice.value = revokeResultText(reply.data.cancel); router.reload({ only: ['authorizations'] }); return; }
  revokeFailure.value = reply;
  // Estado mudou no SERVER (revisão antiga, já final, já iniciada): relê a lista.
  if (reply.state === 'refused' && (reply.status === 412 || reply.status === 409)) router.reload({ only: ['authorizations'] });
}
function askRevoke(authorization: WriteAuthorization) { revokeFailure.value = null; revokeNotice.value = null; revoking.value = authorization; }
</script>

<template>
  <SettingsLayout active="write" subtitle="Escrita" :user="user" :server-state="serverState">
    <!-- ===== Política ===== -->
    <div v-if="policy.state === 'forbidden'" class="panel">
      <div class="state">
        <strong>Sem permissão para ver a política de escrita</strong>
        <span>Só administradores da organização e administradores globais leem e mudam a política de escrita offline. A decisão é do SERVER.</span>
      </div>
    </div>
    <div v-else-if="policy.state !== 'ready' || !current" class="panel">
      <div class="state state-error" role="alert">
        <strong>Não foi possível consultar a política de escrita</strong>
        <span>O SERVER não respondeu como esperado. Nada foi alterado.</span>
        <button class="ui-btn ui-btn-outline" type="button" @click="router.reload()">Tentar novamente</button>
      </div>
    </div>
    <form v-else class="panel" aria-labelledby="wr-title" @submit.prevent="request">
      <div class="panel-head">
        <div>
          <h2 id="wr-title" class="panel-title">Escrita offline da organização</h2>
          <p class="panel-desc">Com o SERVER fora de alcance, o AGENT só escreve em equipamento se esta política estiver <strong>ligada</strong> e a ação tiver teto maior que zero. Vem <strong>desligada</strong>; ligar (ou ampliar um teto) pede a prova do autenticador e fica auditado.</p>
        </div>
      </div>
      <p v-if="notice" class="notice" data-tone="ok" role="status">{{ notice }}</p>
      <p v-if="problem && !confirming" class="notice" data-tone="err" role="alert">{{ problem }}</p>

      <ul class="v3-list" aria-label="Interruptor da escrita offline">
        <li class="v3-item v3-switch">
          <div class="v3-item-title"><strong>Permitir escrita offline</strong><span class="w4-note">Desligar revoga as autorizações offline que ainda não foram entregues a um AGENT; o que um AGENT já recebeu vale só até a validade.</span></div>
          <span class="t9-switch-end">
            <StatusPill :tone="current.offline_write_enabled ? 'warn' : 'neutral'" :label="current.offline_write_enabled ? 'Ligada' : 'Desligada'" />
            <label class="switch-row"><span class="sr-only">Permitir escrita offline</span><input v-model="form.enabled" class="switch-input" type="checkbox" role="switch"><span class="switch-track" aria-hidden="true"></span></label>
          </span>
        </li>
      </ul>

      <div class="t9-limits">
        <div v-for="type in TYPES" :key="type" class="field">
          <label :for="`wr-${type}`">Teto de validade: {{ TYPE_LABEL[type] }} (minutos)</label>
          <input :id="`wr-${type}`" v-model="form.ceilings[type]" class="ui-input" inputmode="numeric" maxlength="6" placeholder="Padrão" :aria-invalid="errorOf(type) ? 'true' : undefined" :aria-describedby="`wr-${type}-hint wr-${type}-error`">
          <p :id="`wr-${type}-hint`" class="field-hint">Em vigor: {{ durationText(current.effective_ceilings[type]) }}. Vazio = padrão provisório; 0 = sem escrita offline; de {{ 900 / 60 }} minutos a {{ max / 86400 }} dias.</p>
          <FieldError :id="`wr-${type}-error`" :message="errorOf(type) ?? undefined" />
        </div>
      </div>

      <ul class="v4-rules" aria-label="O que estas configurações significam">
        <li>O teto limita a validade de cada autorização de escrita offline do tipo; reduzir um teto não encurta o que já foi emitido.</li>
        <li>Habilitar não dá permissão a ninguém: cada escrita continua exigindo permissão explícita, escopo e validade, e o AGENT só usa o que o SERVER autorizou. Reiniciar ou retransmitir não renova o prazo.</li>
      </ul>

      <div class="panel-actions">
        <p class="field-hint">Revisão {{ current.row_version }}<template v-if="current.row_version === 1"> (padrão: nunca gravada)</template><template v-if="current.updated_by"> · por {{ current.updated_by }}</template></p>
        <button class="ui-btn ui-btn-primary ui-btn-lg" type="submit" :disabled="busy || !dirty">{{ busy ? 'Gravando…' : proofNeeded ? 'Revisar e gravar…' : 'Gravar política' }}</button>
      </div>
    </form>

    <!-- ===== Autorizações ===== -->
    <section class="panel" aria-labelledby="wr-auth-title">
      <div class="panel-head">
        <div>
          <h2 id="wr-auth-title" class="panel-title">Autorizações de escrita</h2>
          <p class="panel-desc">Emitidas pelo SERVER para cada mudança (online, 15 minutos; offline, até o teto). Revogar cancela a mudança que a carrega, se ela ainda não começou.</p>
        </div>
      </div>
      <p v-if="revokeNotice" class="notice" data-tone="ok" role="status">{{ revokeNotice }}</p>
      <div class="chips" role="group" aria-label="Filtrar por situação">
        <button v-for="f in FILTERS" :key="f.label" class="chip" type="button" :aria-pressed="filter === f.key" @click="nav({ state: f.key, cursor: null })">{{ f.label }}</button>
      </div>
      <div v-if="authorizations.state === 'forbidden'" class="state" role="status"><strong>Sem permissão para ver as autorizações</strong><span>O SERVER não liberou a leitura para a sua conta (sem vínculo ativo, ou organização suspensa).</span></div>
      <div v-else-if="authorizations.state !== 'ready'" class="state state-error" role="alert"><strong>Não foi possível consultar as autorizações</strong><span>O SERVER não respondeu como esperado. A lista não é mostrada como vazia.</span><button class="ui-btn ui-btn-outline" type="button" @click="router.reload()">Tentar novamente</button></div>
      <div v-else-if="authorizations.data.length === 0" class="state"><strong>{{ filter ? 'Nenhuma autorização nesta situação' : 'Nenhuma autorização de escrita' }}</strong><span>{{ filter ? 'Escolha “Todas” para ver as demais.' : 'Elas aparecem quando uma mudança é confirmada e o SERVER a autoriza.' }}</span></div>
      <ul v-else class="v3-list" aria-label="Autorizações de escrita">
        <li v-for="a in authorizations.data" :key="a.id" class="v3-item">
          <div class="v3-item-title">
            <strong>{{ TYPE_LABEL[a.action_type] }} · ativo <span class="mono">{{ a.asset_id }}</span></strong>
            <span class="w4-note">{{ ORIGIN_LABEL[a.origin] }} por <span class="mono">{{ a.authorized_by }}</span> · mudança <span class="mono">{{ a.change_id }}</span> · AGENT <span class="mono">{{ a.agent_id }}</span></span>
            <span class="w4-note">Emitida {{ when(a.issued_at_unix_seconds) }} · válida de {{ when(a.not_before_unix_seconds) }} até {{ when(a.valid_until_unix_seconds) }} · {{ a.offline_ok ? 'permite escrita offline' : 'só com o SERVER' }}</span>
            <span v-if="a.revoked_at_unix_seconds" class="w4-note">Revogada {{ when(a.revoked_at_unix_seconds) }}<template v-if="a.revoked_code"> ({{ REVOKED_LABEL[a.revoked_code] ?? a.revoked_code }})</template></span>
          </div>
          <span class="t9-switch-end">
            <StatusPill v-bind="STATE_LABEL[a.state]" />
            <button v-if="policy.state === 'ready' && revocable(a)" class="ui-btn ui-btn-outline ui-btn-danger w4-link-btn" type="button" @click="askRevoke(a)">Revogar…</button>
          </span>
        </li>
      </ul>
      <div v-if="authorizations.state === 'ready' && authorizations.nextCursor" class="w4-foot"><span>{{ authorizations.data.length }} autorizações nesta página</span><nav class="foot-actions" aria-label="Paginação das autorizações"><button class="page-btn" type="button" @click="nav({ cursor: authorizations.nextCursor })">Mais antigas ›</button></nav></div>
    </section>

    <OperationConfirm v-if="confirming" :title="form.enabled && !current?.offline_write_enabled ? 'Ligar a escrita offline' : 'Ampliar o teto da escrita offline'" subtitle="Confirmação com a prova do autenticador"
      confirm-label="Confirmar e gravar" busy-label="Gravando…" :busy="busy" danger :error="problem ?? undefined" @confirm="save" @close="close">
      <p class="wide"><strong>Com a escrita offline ligada, um AGENT isolado do SERVER pode alterar equipamento</strong> dentro de uma autorização já emitida, até a validade dela. Isto não concede permissão a ninguém: cada escrita ainda exige permissão explícita, escopo e validade. Desligar depois revoga o que ainda não foi entregue; o que um AGENT já recebeu vale até a validade.</p>
      <div class="field wide">
        <label for="wr-proof">{{ factorOn ? 'Código do autenticador (6 dígitos)' : reauthLabel(factorOn) }}</label>
        <ReauthInput id="wr-proof" v-model="proof" :factor-on="factorOn" :aria-invalid="proofError ? 'true' : undefined" aria-describedby="wr-proof-error" />
        <FieldError id="wr-proof-error" :message="proofError ?? undefined" />
      </div>
    </OperationConfirm>

    <OperationConfirm v-if="revoking" title="Revogar a autorização de escrita" :subtitle="`${TYPE_LABEL[revoking.action_type]} · ativo ${revoking.asset_id}`" danger :busy="revokeBusy" :error="revokeProblem ?? undefined"
      confirm-label="Revogar autorização" busy-label="Revogando…" @confirm="revoke" @close="revoking = null">
      <p class="wide">Revogar é <strong>cancelar a mudança</strong> que carrega esta autorização. Se a mudança ainda não foi entregue, é cancelada na hora; se já foi entregue a um AGENT, o cancelamento é <strong>pedido</strong>: o AGENT fica impedido de começar e a mudança fecha com a prova de que nada foi escrito. Se a escrita já começou, o SERVER recusa: o que foi escrito não se desfaz.</p>
    </OperationConfirm>
  </SettingsLayout>
</template>
