<script setup lang="ts">
import { useForm } from '@inertiajs/vue3';
import { computed, ref, useId } from 'vue';
import FieldError from '../../Components/FieldError.vue';
import ModalDialog from '../../Components/ModalDialog.vue';
import { permissionLabel, type RoleCatalog } from '../../lib/accessCatalog';
import { forgetIdempotencyKey, idempotencyKey } from '../../lib/idempotency';
import { daysToSeconds, type Account, type ServiceToken } from '../../lib/serviceAccounts';

// As cinco ações sobre uma conta existente. Quem pode, o escopo, a validade, o limite e o TOTP são decididos pelo SERVER; a tela só repassa e
// mostra a resposta dele. O código TOTP vai ao SERVER uma vez e é esvaziado ao fim de cada envio (nunca entra na chave de idempotência).
type Kind = 'issue' | 'adopt' | 'narrow' | 'revoke-account' | 'revoke-token';
const props = defineProps<{ kind: Kind; organizationId: string; account: Account; token?: ServiceToken; roles: RoleCatalog }>();
const emit = defineEmits<{ close: [] }>();

const id = useId();
const form = useForm({ totp_code: '', label: '', days: '', scopes: [...props.account.scopes], idempotency_key: '' });
const localDays = ref<string | null>(null);
const errors = computed<Record<string, string>>(() => ({ ...(form.errors as Record<string, string>), ...(localDays.value ? { expires_in_seconds: localDays.value } : {}) }));
const needsTotp = computed(() => props.kind === 'issue' || props.kind === 'adopt');
const danger = computed(() => props.kind === 'revoke-account' || props.kind === 'revoke-token');
const unchanged = computed(() => props.kind === 'narrow' && (form.scopes.length === 0 || form.scopes.length === props.account.scopes.length));

const COPY: Record<Kind, { title: string; button: string }> = {
  issue: { title: 'Emitir token', button: 'Emitir token' },
  adopt: { title: 'Adotar conta', button: 'Adotar conta' },
  narrow: { title: 'Reduzir escopos', button: 'Reduzir escopos' },
  'revoke-account': { title: 'Revogar conta', button: 'Revogar conta' },
  'revoke-token': { title: 'Revogar token', button: 'Revogar token' },
};
const subtitle = computed(() => props.kind === 'revoke-token' && props.token ? `Token …${props.token.hint} da conta ${props.account.name}` : `Conta ${props.account.name}`);

async function submit() {
  form.clearErrors();
  localDays.value = null;
  const base = `/organizations/${encodeURIComponent(props.organizationId)}/service-accounts/${encodeURIComponent(props.account.id)}`;
  const revision = props.account.revision;
  let method: 'post' | 'patch' | 'delete' = 'post';
  let url = base;
  let content: Record<string, unknown> = {};
  let keyed = true;
  if (props.kind === 'issue') {
    const seconds = daysToSeconds(form.days);
    if (form.days.trim() !== '' && seconds === null) { localDays.value = 'Informe a validade em dias inteiros, maior que zero.'; return; }
    url = `${base}/tokens`;
    content = { label: form.label.trim() || null, expires_in_seconds: seconds };
  } else if (props.kind === 'adopt') {
    url = `${base}/adopt`;
    content = { revision };
  } else if (props.kind === 'narrow') {
    method = 'patch';
    content = { revision, scopes: [...form.scopes].sort() };
  } else if (props.kind === 'revoke-account') {
    method = 'delete';
    content = { revision };
    keyed = false;
  } else {
    if (!props.token) return;
    method = 'delete';
    url = `${base}/tokens/${encodeURIComponent(props.token.id)}`;
    keyed = false;
  }
  const scope = `service-account:${props.kind}:${props.account.id}:${props.token?.id ?? ''}`;
  const key = keyed ? await idempotencyKey(scope, content) : null;
  form.transform(() => ({ ...content, ...(needsTotp.value ? { totp_code: form.totp_code } : {}), ...(key ? { idempotency_key: key } : {}) }))[method](url, {
    preserveScroll: true,
    onSuccess: () => { forgetIdempotencyKey(scope); emit('close'); },
    onFinish: () => form.reset('totp_code'),
  });
}
</script>

<template>
  <ModalDialog :title="COPY[kind].title" :subtitle="subtitle" @close="emit('close')">
    <form autocomplete="off" @submit.prevent="submit">
      <div class="dlg-body">
        <template v-if="kind === 'issue'">
          <div class="field wide">
            <label :for="`${id}-label`">Rótulo</label>
            <input :id="`${id}-label`" v-model="form.label" class="ui-input" maxlength="80" autofocus placeholder="Para que este token serve" :aria-invalid="Boolean(errors.label)" :aria-describedby="errors.label ? `${id}-label-error` : undefined">
            <FieldError :id="`${id}-label-error`" :message="errors.label" />
          </div>
          <div class="field wide">
            <label :for="`${id}-days`">Validade (dias)</label>
            <input :id="`${id}-days`" v-model="form.days" class="ui-input" type="number" min="1" step="1" inputmode="numeric" :aria-invalid="Boolean(errors.expires_in_seconds)" :aria-describedby="`${id}-days-hint${errors.expires_in_seconds ? ` ${id}-days-error` : ''}`">
            <p :id="`${id}-days-hint`" class="field-hint">Em branco: o SERVER aplica o prazo padrão. O SERVER define o mínimo e o máximo, e o token não é renovado: para renovar, emita outro.</p>
            <FieldError :id="`${id}-days-error`" :message="errors.expires_in_seconds" />
          </div>
          <p class="field-hint wide">O valor aparece uma única vez, logo depois de confirmar. A conta pode ter poucos tokens ativos ao mesmo tempo, para trocar sem parar a automação.</p>
        </template>
        <p v-else-if="kind === 'adopt'" class="notice wide" data-tone="warn">Você passa a ser a pessoa dona: a conta age como você a partir de agora, com os seus acessos. O SERVER revoga TODOS os tokens existentes da conta (quem os usa perde o acesso já) e você emite novos.</p>
        <fieldset v-else-if="kind === 'narrow'" class="field wide rule-fieldset" :aria-describedby="errors.scopes ? `${id}-scopes-error` : undefined">
          <legend>Escopos que permanecem</legend>
          <p class="field-hint">Os escopos só diminuem, e a mudança vale já para todos os tokens da conta. Para ampliar o poder de uma conta, crie outra.</p>
          <label v-for="scope in account.scopes" :key="scope" class="rule-check">
            <input v-model="form.scopes" type="checkbox" :value="scope">
            <span>{{ permissionLabel(roles.data, scope) }} <span class="mono field-hint">{{ scope }}</span></span>
          </label>
          <FieldError :id="`${id}-scopes-error`" :message="errors.scopes" />
        </fieldset>
        <p v-else-if="kind === 'revoke-account'" class="notice wide" data-tone="err">Revogar a conta “{{ account.name }}” revoga também TODOS os seus tokens, com efeito imediato: quem os usa é recusado no próximo pedido. A revogação é definitiva.</p>
        <p v-else class="notice wide" data-tone="err">O token …{{ token?.hint }} deixa de valer já: o próximo pedido feito com ele é recusado. Os demais tokens da conta continuam válidos.</p>

        <div v-if="needsTotp" class="field wide">
          <label :for="`${id}-totp`">Código atual do autenticador <span class="req" aria-hidden="true">*</span></label>
          <input :id="`${id}-totp`" v-model="form.totp_code" class="ui-input otp-input" inputmode="numeric" autocomplete="one-time-code" pattern="[0-9]{6}" maxlength="6" required :aria-invalid="Boolean(errors.totp_code)" :aria-describedby="errors.totp_code ? `${id}-totp-error` : undefined">
          <FieldError :id="`${id}-totp-error`" :message="errors.totp_code" />
        </div>
        <p v-if="errors.account || errors.token" class="notice wide" data-tone="err" role="alert">{{ errors.account ?? errors.token }}</p>
      </div>
      <div class="dlg-foot">
        <span class="field-hint">{{ needsTotp ? 'O código vai só ao SERVER, uma vez.' : 'O SERVER confirma antes de a tela dar a ação por feita.' }}</span>
        <div class="dlg-actions">
          <button class="ui-btn ui-btn-outline" type="button" @click="emit('close')">Cancelar</button>
          <button class="ui-btn" :class="danger ? 'ui-btn-outline ui-btn-danger' : 'ui-btn-primary'" type="submit" :disabled="form.processing || unchanged">{{ form.processing ? 'Aguardando o SERVER…' : COPY[kind].button }}</button>
        </div>
      </div>
    </form>
  </ModalDialog>
</template>
