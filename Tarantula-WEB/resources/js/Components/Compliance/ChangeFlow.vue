<script setup lang="ts">
import { computed, onMounted, ref, useId } from 'vue';
import ModalDialog from '../ModalDialog.vue';
import ReauthInput from '../ReauthInput.vue';
import StatusPill from '../StatusPill.vue';
import ChangeTracker from './ChangeTracker.vue';
import { formatUnix } from '../../lib/activity';
import { problemText, type Failure } from '../../lib/compliance';
import { blockedText, confirmIssues, confirmable, notRestorableText, type NotRestorable } from '../../lib/changePreview';
import { callJson, mutate } from '../../lib/json';
import { reauthBody, reauthLabel, useFactorOn } from '../../lib/reauth';

// "Corrigir" em dois passos, SEMPRE: prévia (comandos renderizados pelo modelo, pré-condições, transporte, bloqueios) -> confirmação (motivo,
// ciência do impacto e TOTP). Nada é escrito aqui: o SERVER decide cada coisa e só o estado `completed` é sucesso. Esta tela nunca reenvia sozinha
// depois de `preview_stale`: pede uma nova prévia. O TOTP vai só no corpo do `confirm`, é limpo depois de enviado e nunca fica em URL ou storage.
type Preview = {
  asset_id: string; steps: Record<string, unknown>[]; preconditions: Record<string, unknown>[]; transport: string | null; max_duration_ms: number | null; blocked: string[];
  preview: { id: string; digest: string; expires_at_unix_seconds: number } | null;
  restore?: { version_id: string; predicted: { vlan: string; from: string | null; to: string }[]; not_restorable: NotRestorable[]; not_restorable_total: number };
};
type Step = { action: string; params?: Record<string, string>; rule_id?: string; policy_id?: string };
const props = defineProps<{ organizationId: string; assetId: string; hostname: string; steps: Step[]; restoreVersion?: string; omitted?: number; canCancel: boolean; canResolve: boolean; totpKnownRequired?: boolean | null }>();
const emit = defineEmits<{ close: [] }>();

const id = useId();
const base = computed(() => `/organizations/${encodeURIComponent(props.organizationId)}/compliance/api`);
const phase = ref<'loading' | 'preview' | 'tracking'>('loading');
const preview = ref<Preview | null>(null);
const failure = ref<Failure | null>(null);
const changeId = ref<string | null>(null);

async function load() {
  phase.value = 'loading'; failure.value = null; preview.value = null;
  // Restauração (DEC-019): o SERVER deriva os passos da diferença entre a versão atual e a alvo; daqui em diante é a mesma prévia -> confirmação.
  const reply = props.restoreVersion
    ? await callJson<Preview>('POST', `${base.value}/assets/${encodeURIComponent(props.assetId)}/versions/${encodeURIComponent(props.restoreVersion)}/restore`, {})
    : await callJson<Preview>('POST', `${base.value}/changes/preview`, { asset_id: props.assetId, steps: props.steps });
  if (reply.ok) preview.value = reply.data; else failure.value = reply;
  phase.value = 'preview';
}
onMounted(load);

const reason = ref('');
const acknowledged = ref(false);
const factorOn = useFactorOn();
const totp = ref('');
const sending = ref(false);
const problem = ref<string | null>(null);
const stale = ref(false);
const issues = computed(() => confirmIssues({ reason: reason.value, acknowledged: acknowledged.value, totp: totp.value, totpRequired: props.totpKnownRequired === true, factorOn: factorOn.value }));
const canConfirm = computed(() => confirmable(preview.value));
const expired = computed(() => preview.value?.preview !== null && preview.value !== null && !canConfirm.value && preview.value.blocked.length === 0);

async function submit() {
  const p = preview.value;
  if (!p?.preview || sending.value || issues.value.length) { problem.value = issues.value[0] ?? null; return; }
  sending.value = true; problem.value = null; stale.value = false;
  const trimmed = reason.value.trim();
  const scope = `change:${props.assetId}`;
  const created = await mutate<{ id: string; row_version: number }>(`${scope}:create`, 'POST', `${base.value}/changes`, { preview_id: p.preview.id, digest: p.preview.digest, reason: trimmed });
  if (!created.ok) { sending.value = false; handle(created); return; }
  const code = totp.value;
  totp.value = '';
  const confirmed = await mutate<{ state: string }>(`${scope}:confirm:${created.data.id}`, 'POST', `${base.value}/changes/${encodeURIComponent(created.data.id)}/confirm`,
    { row_version: created.data.row_version, digest: p.preview.digest, reason: trimmed, allow_offline: false, ...reauthBody(factorOn.value, code) });
  sending.value = false;
  changeId.value = created.data.id; // a mudança existe (estado `requested`) mesmo que a confirmação falhe: ela é acompanhada, nunca perdida
  if (!confirmed.ok) { handle(confirmed, true); phase.value = 'tracking'; return; }
  phase.value = 'tracking';
}
function handle(reply: Failure, afterCreate = false) {
  if (reply.code === 'preview_stale') stale.value = true;
  // Depois de criada, a mudança existe (estado "Solicitada") e nunca se reenvia sozinha: a pessoa a acompanha, cancela e gera outra prévia.
  problem.value = problemText(reply) + (afterCreate ? ' A mudança foi solicitada (estado “Solicitada”) mas não foi confirmada: acompanhe-a abaixo; para tentar de novo, cancele-a e gere uma nova prévia.' : '');
}
const when = (s: number) => formatUnix(s);
const cmd = (step: Record<string, unknown>): string => String(['command', 'rendered', 'rendered_command', 'text'].map((k) => step[k]).find((v) => typeof v === 'string') ?? '');
const plain = (item: Record<string, unknown>): string => Object.entries(item).filter(([, v]) => ['string', 'number', 'boolean'].includes(typeof v)).map(([k, v]) => `${k}: ${String(v)}`).join(' · ').slice(0, 600);
const met = (item: Record<string, unknown>): boolean | null => (typeof item.met === 'boolean' ? item.met : null);
</script>

<template>
  <ModalDialog :title="phase === 'tracking' ? 'Acompanhar mudança' : restoreVersion ? 'Restaurar versão: prévia da mudança' : 'Corrigir: prévia da mudança'" :subtitle="hostname" @close="emit('close')">
    <div v-if="phase === 'loading'" class="dlg-body"><p class="wide" role="status">Calculando a prévia no SERVER…</p></div>

    <div v-else-if="phase === 'tracking' && changeId" class="dlg-body cmp-flow-body">
      <ChangeTracker :organization-id="organizationId" :change-id="changeId" :can-cancel="canCancel" :can-resolve="canResolve" class="wide" />
      <p v-if="problem" class="notice wide" data-tone="err" role="alert">{{ problem }}</p>
    </div>

    <template v-else>
      <div class="dlg-body cmp-flow-body">
        <p v-if="failure" class="notice wide" data-tone="err" role="alert">{{ problemText(failure) }} Nada foi solicitado.</p>
        <template v-else-if="preview">
          <p class="notice wide" data-tone="warn">Esta é uma <strong>prévia</strong>: nada foi enviado ao equipamento. Só os comandos listados abaixo, renderizados pelo modelo, seriam enviados.</p>
          <p v-if="omitted" class="notice wide" data-tone="warn">Só os primeiros 20 passos entram numa mudança; {{ omitted }} correção{{ omitted === 1 ? '' : 'ões' }} ficou de fora. Corrija o restante depois.</p>
          <div v-if="preview.blocked.length" class="wide" role="alert">
            <h3 class="cmp-sub">Bloqueada: não pode ser solicitada</h3>
            <ul class="cmp-blocked"><li v-for="code in preview.blocked" :key="code"><span class="mono strong">{{ code }}</span><span>{{ blockedText(code) }}</span></li></ul>
          </div>
          <div v-if="preview.restore" class="wide">
            <h3 class="cmp-sub">O que seria restaurado <StatusPill tone="neutral" label="previsto" /></h3>
            <ul v-if="preview.restore.predicted.length" class="cmp-pre"><li v-for="item in preview.restore.predicted" :key="item.vlan"><span class="mono">VLAN {{ item.vlan }}: {{ item.from ?? '(não existe)' }} → {{ item.to }}</span></li></ul>
            <p v-else class="field-hint">Nada que o modelo do equipamento saiba escrever.</p>
            <template v-if="preview.restore.not_restorable.length">
              <h3 class="cmp-sub">Não restaurável por este modelo <StatusPill tone="warn" label="não será enviado" /></h3>
              <ul class="cmp-blocked"><li v-for="(item, index) in preview.restore.not_restorable" :key="index"><span>{{ notRestorableText(item) }}</span></li></ul>
              <p v-if="preview.restore.not_restorable_total > preview.restore.not_restorable.length" class="field-hint">Mostrando {{ preview.restore.not_restorable.length }} de {{ preview.restore.not_restorable_total }} itens.</p>
              <p class="field-hint">Ao fim, a configuração do equipamento pode continuar diferente da versão escolhida nestes pontos: confira depois da verificação.</p>
            </template>
          </div>
          <div class="wide">
            <h3 class="cmp-sub">Comandos que seriam executados <StatusPill tone="neutral" label="previsto" /></h3>
            <ol v-if="preview.steps.length" class="cmp-cmds"><li v-for="(step, index) in preview.steps" :key="index"><pre class="cmp-cmd mono" tabindex="0">{{ cmd(step) || plain(step) }}</pre></li></ol>
            <p v-else class="field-hint">Nenhum comando foi renderizado (o SERVER não calcula comandos de uma prévia bloqueada).</p>
          </div>
          <div v-if="preview.preconditions.length" class="wide">
            <h3 class="cmp-sub">Pré-condições</h3>
            <ul class="cmp-pre"><li v-for="(item, index) in preview.preconditions" :key="index"><StatusPill :tone="met(item) === true ? 'ok' : met(item) === false ? 'err' : 'neutral'" :label="met(item) === true ? 'Atendida' : met(item) === false ? 'Não atendida' : 'Sem resultado'" /><span class="mono">{{ plain(item) }}</span></li></ul>
          </div>
          <dl class="cmp-facts wide">
            <div><dt>Transporte</dt><dd class="mono">{{ preview.transport ?? '—' }}</dd></div>
            <div v-if="preview.max_duration_ms"><dt>Duração máxima</dt><dd>{{ Math.round(preview.max_duration_ms / 1000) }} s</dd></div>
            <div v-if="preview.preview"><dt>A prévia vale até</dt><dd>{{ when(preview.preview.expires_at_unix_seconds) }}</dd></div>
          </dl>
          <p v-if="expired" class="notice wide" data-tone="warn" role="alert">A prévia expirou (vale 10 minutos). Gere uma nova prévia.</p>

          <template v-if="canConfirm">
            <h3 class="cmp-sub wide">Confirmar</h3>
            <div class="field wide"><label :for="`${id}-reason`">Motivo <span class="req" aria-hidden="true">*</span></label>
              <textarea :id="`${id}-reason`" v-model="reason" class="ui-input" rows="2" maxlength="300" required></textarea>
              <p class="field-hint">De 3 a 300 caracteres. Fica no registro da mudança; não escreva segredos.</p></div>
            <label class="cmp-radio wide"><input v-model="acknowledged" type="checkbox"> Entendo que estes comandos serão enviados a {{ hostname }} e podem afetar o serviço.</label>
            <div class="field wide"><label :for="`${id}-totp`">{{ reauthLabel(factorOn) }} <span v-if="totpKnownRequired === true" class="req" aria-hidden="true">*</span></label>
              <ReauthInput :id="`${id}-totp`" v-model="totp" :factor-on="factorOn" :required="totpKnownRequired === true" />
              <p class="field-hint">A confirmação exige um código novo (ou, com o segundo fator da conta desligado, a sua senha atual), salvo se a organização desligou a confirmação por TOTP (o padrão é exigir). Vai só nesta confirmação.</p></div>
          </template>
          <p v-if="stale" class="notice wide" data-tone="warn" role="alert">O estado do equipamento mudou desde a prévia. Nada foi enviado: gere uma nova prévia e confira de novo.</p>
          <p v-if="problem && !stale" class="notice wide" data-tone="err" role="alert">{{ problem }}</p>
        </template>
      </div>
      <div class="dlg-foot">
        <span class="field-hint">{{ issues.length && canConfirm ? issues[0] : '' }}</span>
        <div class="dlg-actions">
          <button class="ui-btn ui-btn-outline ui-btn-lg" type="button" @click="emit('close')">Fechar</button>
          <button v-if="failure || stale || expired || (preview && preview.blocked.length === 0 && !preview.preview)" class="ui-btn ui-btn-outline ui-btn-lg" type="button" @click="load">Gerar nova prévia</button>
          <button v-if="canConfirm" class="ui-btn ui-btn-primary ui-btn-lg" type="button" :disabled="sending" @click="submit">{{ sending ? 'Enviando…' : 'Solicitar e confirmar' }}</button>
        </div>
      </div>
    </template>
  </ModalDialog>
</template>
