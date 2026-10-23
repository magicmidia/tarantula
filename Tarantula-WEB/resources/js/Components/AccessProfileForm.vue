<script setup lang="ts">
import { useForm } from '@inertiajs/vue3';
import { computed, useId, watch } from 'vue';
import { forgetIdempotencyKey, idempotencyKey } from '../lib/idempotency';
import FieldError from './FieldError.vue';

// Nome de exibição e e-mail de uma conta (a própria em Segurança; qualquer uma, para o administrador global, na tela da
// conta). O login é imutável e fica fora do formulário. Só o que mudou segue ao SERVER, junto com a revisão lida.
const props = defineProps<{
  account: { username: string; display_name: string; email: string | null; revision: number };
  endpoint: string;
  scope: string;
  dialog?: boolean;
}>();
const emit = defineEmits<{ done: []; cancel: [] }>();

const id = useId();
const form = useForm({ display_name: props.account.display_name, email: props.account.email ?? '', revision: props.account.revision, idempotency_key: '' });
const errors = computed(() => form.errors as Record<string, string>);
const changes = computed<Record<string, string>>(() => {
  const result: Record<string, string> = {};
  if (form.display_name !== props.account.display_name) result.display_name = form.display_name;
  if (form.email !== (props.account.email ?? '')) result.email = form.email;
  return result;
});
const unchanged = computed(() => Object.keys(changes.value).length === 0);

// Depois de salvar (ou de recarregar a tela) o SERVER entrega a conta com a revisão nova: o formulário parte dela.
watch(() => [props.account.display_name, props.account.email, props.account.revision], () => {
  form.defaults({ display_name: props.account.display_name, email: props.account.email ?? '', revision: props.account.revision, idempotency_key: '' }).reset();
});

// A chave nasce do conteúdo: repetir depois de um resultado incerto reaproveita a chave; mudar um campo gera outra.
async function submit(): Promise<void> {
  if (unchanged.value) return;
  const sent = { ...changes.value };
  const key = await idempotencyKey(props.scope, { ...sent, revision: props.account.revision });
  form.transform(() => ({ ...sent, revision: props.account.revision, idempotency_key: key })).patch(props.endpoint, {
    preserveScroll: true,
    onSuccess: () => { forgetIdempotencyKey(props.scope); emit('done'); },
  });
}
</script>

<template>
  <form autocomplete="off" @submit.prevent="submit">
    <div :class="dialog ? 'dlg-body' : 'form-grid'">
      <div class="field">
        <label :for="`${id}-login`">Nome de usuário</label>
        <input :id="`${id}-login`" class="ui-input mono" :value="account.username" readonly :aria-describedby="`${id}-login-hint`">
        <small :id="`${id}-login-hint`" class="field-hint">O login não pode ser alterado.</small>
      </div>
      <div class="field">
        <label :for="`${id}-name`">Nome de exibição <span class="req" aria-hidden="true">*</span></label>
        <input :id="`${id}-name`" v-model="form.display_name" class="ui-input" maxlength="120" autocomplete="off" required :aria-invalid="Boolean(errors.display_name)" :aria-describedby="errors.display_name ? `${id}-name-error` : undefined">
        <FieldError :id="`${id}-name-error`" :message="errors.display_name" />
      </div>
      <div class="field wide">
        <label :for="`${id}-email`">E-mail (opcional)</label>
        <input :id="`${id}-email`" v-model="form.email" class="ui-input" type="email" maxlength="254" autocomplete="off" :aria-invalid="Boolean(errors.email)" :aria-describedby="errors.email ? `${id}-email-error` : `${id}-email-hint`">
        <small :id="`${id}-email-hint`" class="field-hint">Vazio remove o e-mail. O e-mail não identifica a conta: o login é o que vale.</small>
        <FieldError :id="`${id}-email-error`" :message="errors.email" />
      </div>
      <p v-if="errors.profile" class="notice wide" data-tone="err" role="alert">{{ errors.profile }}</p>
      <p v-if="errors.revision || errors.idempotency_key" class="notice wide" data-tone="err" role="alert">Recarregue a página e tente novamente.</p>
    </div>
    <div :class="dialog ? 'dlg-foot' : 'panel-actions'">
      <span v-if="dialog"></span><p v-else class="field-hint">A alteração só vale depois que o SERVER a confirma.</p>
      <div :class="dialog ? 'dlg-actions' : undefined">
        <button v-if="dialog" class="ui-btn ui-btn-outline ui-btn-lg" type="button" @click="emit('cancel')">Cancelar</button>
        <button class="ui-btn ui-btn-primary ui-btn-lg" type="submit" :disabled="form.processing || unchanged">{{ form.processing ? 'Salvando…' : 'Salvar perfil' }}</button>
      </div>
    </div>
  </form>
</template>
