<script setup lang="ts">
import { computed, reactive, useId } from 'vue';
import { useForm } from '@inertiajs/vue3';
import FieldError from '../../Components/FieldError.vue';
import ModalDialog from '../../Components/ModalDialog.vue';
import { forgetIdempotencyKey, idempotencyKey } from '../../lib/idempotency';
import { missingSecret, secretPayload, typeLabel, type Credential } from '../../lib/credentials';
import SecretFields from './SecretFields.vue';

// Rotação do segredo (PUT .../secret): o novo valor substitui o antigo e o antigo deixa de valer. O valor atual não existe na
// tela e não é lido do SERVER. O campo é esvaziado depois de cada envio, com sucesso ou erro.
const props = defineProps<{ organizationId: string; credential: Credential }>();
const emit = defineEmits<{ close: []; stale: [message: string] }>();

const id = useId();
const form = useForm({ revision: props.credential.revision, credential: '' }); // `credential` só ancora a mensagem geral de erro
const secretValues = reactive<Record<string, string>>({});
const errors = computed(() => form.errors as Record<string, string>);
function clearSecrets() { for (const key of Object.keys(secretValues)) secretValues[key] = ''; }

async function submit() {
  form.clearErrors();
  const missing = missingSecret(props.credential.type, secretValues);
  if (missing.length) { form.setError('credential', `Preencha: ${missing.join(', ')}.`); return; }
  const scope = `credential-secret:${props.credential.id}`;
  const content = { secret: secretPayload(props.credential.type, secretValues), revision: props.credential.revision };
  const key = await idempotencyKey(scope, content);
  form.transform(() => ({ ...content, idempotency_key: key }))
    .put(`/organizations/${encodeURIComponent(props.organizationId)}/credentials/${encodeURIComponent(props.credential.id)}/secret`, {
      preserveScroll: true,
      onSuccess: () => { forgetIdempotencyKey(scope); emit('close'); },
      onError: (problems: Record<string, string>) => { if (problems.revision) emit('stale', problems.revision); },
      onFinish: clearSecrets,
    });
}
</script>

<template>
  <ModalDialog title="Rotacionar segredo" :subtitle="`${credential.name} · ${typeLabel(credential.type)}`" @close="emit('close')">
    <form autocomplete="off" @submit.prevent="submit">
      <div class="dlg-body">
        <p class="notice wide" role="note">Digite o novo valor. O atual não é exibido e não pode ser lido. Ao salvar, o SERVER o substitui e o valor antigo deixa de valer (revisão do segredo {{ credential.secret_revision }} → {{ credential.secret_revision + 1 }}).</p>
        <SecretFields :type="credential.type" :values="secretValues" :errors="errors" rotating />
        <FieldError :id="`${id}-secret-error`" class="wide" :message="errors.secret" />
        <p v-if="errors.credential" class="notice wide" data-tone="err" role="alert">{{ errors.credential }}</p>
        <p v-if="errors.revision" class="notice wide" data-tone="err" role="alert">{{ errors.revision }}</p>
        <p v-if="Object.keys(errors).length" class="field-hint wide">Por segurança o campo foi limpo: digite o novo valor de novo antes de enviar.</p>
      </div>
      <div class="dlg-foot">
        <span></span>
        <div class="dlg-actions">
          <button class="ui-btn ui-btn-outline ui-btn-lg" type="button" @click="emit('close')">Cancelar</button>
          <button class="ui-btn ui-btn-primary ui-btn-lg" type="submit" :disabled="form.processing">{{ form.processing ? 'Substituindo…' : 'Substituir segredo' }}</button>
        </div>
      </div>
    </form>
  </ModalDialog>
</template>
