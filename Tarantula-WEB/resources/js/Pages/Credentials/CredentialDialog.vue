<script setup lang="ts">
import { computed, reactive, useId, watch } from 'vue';
import { useForm } from '@inertiajs/vue3';
import FieldError from '../../Components/FieldError.vue';
import ModalDialog from '../../Components/ModalDialog.vue';
import { forgetIdempotencyKey, idempotencyKey } from '../../lib/idempotency';
import { CREDENTIAL_TYPES, PURPOSES, localInputToUnix, missingSecret, purposeOf, secretPayload, typesFor, unixToLocalInput, type Credential, type CredentialPurpose, type CredentialType } from '../../lib/credentials';
import SecretFields from './SecretFields.vue';

// Criar (com o segredo) ou editar os metadados (sem segredo e sem tipo) de um perfil. O segredo vive só neste componente, fora
// do formulário do Inertia, e é esvaziado ao fim de cada envio, com sucesso ou erro.
const props = defineProps<{ organizationId: string; credential: Credential | null; notice?: string }>();
const emit = defineEmits<{ close: []; stale: [message: string] }>();

const id = useId();
const base = computed(() => `/organizations/${encodeURIComponent(props.organizationId)}/credentials`);
const editing = computed(() => props.credential !== null);
const form = useForm({
  name: props.credential?.name ?? '', type: (props.credential?.type ?? 'ssh_password') as CredentialType, purpose: (props.credential ? purposeOf(props.credential) : 'asset') as CredentialPurpose, description: props.credential?.description ?? '',
  username: props.credential?.username ?? '', expires: unixToLocalInput(props.credential?.expires_at_unix_seconds), revision: props.credential?.revision ?? 1,
  credential: '', // só ancora a mensagem geral de erro (setError); o corpo enviado é montado em transform()
});
const secretValues = reactive<Record<string, string>>({});
const rule = computed(() => CREDENTIAL_TYPES[form.type]);
const errors = computed(() => form.errors as Record<string, string>);

function clearSecrets() { for (const key of Object.keys(secretValues)) secretValues[key] = ''; }
watch(() => form.type, clearSecrets); // trocar o tipo não carrega valores digitados para os campos do outro
// A finalidade restringe os tipos (exportação Git: chave SSH, token ou usuário e senha); trocar para uma que não aceita o tipo escolhido o reinicia.
const types = computed(() => typesFor(form.purpose));
watch(() => form.purpose, () => { if (!types.value.includes(form.type)) form.type = types.value[0]; });

/** Só o que mudou: o PATCH da API mantém o omitido e limpa o que vai em `clear_fields`. */
function patchBody(): Record<string, unknown> {
  const original = props.credential!;
  const body: Record<string, unknown> = {};
  const clear: string[] = [];
  if (form.name !== original.name) body.name = form.name;
  const description = form.description.trim();
  if (description !== (original.description ?? '')) description === '' ? clear.push('description') : (body.description = description);
  if (rule.value.username !== 'absent') {
    const username = form.username.trim();
    if (username !== (original.username ?? '')) username === '' ? clear.push('username') : (body.username = username);
  }
  const expires = localInputToUnix(form.expires);
  if (expires !== original.expires_at_unix_seconds) expires === null ? clear.push('expires_at_unix_seconds') : (body.expires_at_unix_seconds = expires);
  if (clear.length) body.clear_fields = clear;
  return body;
}
const dirty = computed(() => !editing.value || Object.keys(patchBody()).length > 0);

async function submit() {
  form.clearErrors();
  const scope = editing.value ? `credential:${props.credential!.id}` : 'credential:new';
  let content: Record<string, unknown>;
  if (editing.value) {
    content = { ...patchBody(), revision: form.revision };
  } else {
    const missing = missingSecret(form.type, secretValues);
    if (missing.length) { form.setError('credential', `Preencha: ${missing.join(', ')}.`); return; }
    content = {
      name: form.name, type: form.type, purpose: form.purpose, description: form.description.trim() || null,
      username: rule.value.username === 'absent' ? null : form.username.trim() || null,
      expires_at_unix_seconds: localInputToUnix(form.expires), secret: secretPayload(form.type, secretValues),
    };
  }
  const key = await idempotencyKey(scope, content);
  const request = {
    preserveScroll: true,
    onSuccess: () => { forgetIdempotencyKey(scope); emit('close'); },
    onError: (problems: Record<string, string>) => { if (problems.revision) emit('stale', problems.revision); },
    onFinish: clearSecrets,
  };
  const send = form.transform(() => ({ ...content, idempotency_key: key }));
  if (editing.value) send.patch(`${base.value}/${encodeURIComponent(props.credential!.id)}`, request);
  else send.post(base.value, request);
}
</script>

<template>
  <ModalDialog :title="editing ? 'Editar credencial' : 'Nova credencial'" :subtitle="editing ? 'Metadados do perfil. O segredo só muda em “Rotacionar segredo”.' : 'O segredo é gravado cifrado no SERVER e nunca mais é exibido.'" @close="emit('close')">
    <form autocomplete="off" @submit.prevent="submit">
      <div class="dlg-body">
        <p v-if="notice" class="notice wide" data-tone="warn" role="alert">{{ notice }}</p>
        <div class="field wide">
          <label :for="`${id}-name`">Nome <span class="req" aria-hidden="true">*</span></label>
          <input :id="`${id}-name`" v-model="form.name" class="ui-input" required maxlength="160" autofocus autocomplete="off" :aria-invalid="Boolean(errors.name)" :aria-describedby="errors.name ? `${id}-name-error` : `${id}-name-hint`">
          <p :id="`${id}-name-hint`" class="field-hint">Único na organização; maiúsculas e minúsculas não diferenciam.</p>
          <FieldError :id="`${id}-name-error`" :message="errors.name" />
        </div>
        <div class="field wide">
          <label :for="`${id}-purpose`">Finalidade <span class="req" aria-hidden="true">*</span></label>
          <span class="ui-select"><select :id="`${id}-purpose`" v-model="form.purpose" class="ui-input" :disabled="editing" :aria-describedby="`${id}-purpose-hint`">
            <option v-for="(item, key) in PURPOSES" :key="key" :value="key">{{ item.label }}</option>
          </select></span>
          <p :id="`${id}-purpose-hint`" class="field-hint">{{ editing ? 'A finalidade não muda depois de criada: o SERVER a recusa. Para outra finalidade, crie outro perfil.' : PURPOSES[form.purpose].hint }}</p>
          <FieldError :id="`${id}-purpose-error`" :message="errors.purpose" />
        </div>
        <div class="field wide">
          <label :for="`${id}-type`">Tipo <span class="req" aria-hidden="true">*</span></label>
          <span class="ui-select"><select :id="`${id}-type`" v-model="form.type" class="ui-input" :disabled="editing" :aria-describedby="`${id}-type-hint`">
            <option v-for="type in types" :key="type" :value="type">{{ CREDENTIAL_TYPES[type].label }}</option>
          </select></span>
          <p :id="`${id}-type-hint`" class="field-hint">{{ editing ? 'O tipo não muda depois de criado: para outro tipo, crie outro perfil.' : 'Define quais campos de segredo valem.' }}</p>
          <FieldError :id="`${id}-type-error`" :message="errors.type" />
        </div>
        <div v-if="rule.username !== 'absent'" class="field wide">
          <label :for="`${id}-username`">{{ rule.usernameLabel }} <span v-if="rule.username === 'required'" class="req" aria-hidden="true">*</span></label>
          <input :id="`${id}-username`" v-model="form.username" class="ui-input mono" :required="rule.username === 'required'" maxlength="128" autocomplete="off" spellcheck="false" :aria-invalid="Boolean(errors.username)" :aria-describedby="errors.username ? `${id}-username-error` : `${id}-username-hint`">
          <p :id="`${id}-username-hint`" class="field-hint">Identificador que não é secreto.</p>
          <FieldError :id="`${id}-username-error`" :message="errors.username" />
        </div>
        <div class="field wide">
          <label :for="`${id}-description`">Descrição</label>
          <textarea :id="`${id}-description`" v-model="form.description" class="ui-input" rows="2" maxlength="500" :aria-invalid="Boolean(errors.description)" :aria-describedby="errors.description ? `${id}-description-error` : undefined"></textarea>
          <FieldError :id="`${id}-description-error`" :message="errors.description" />
        </div>
        <div class="field wide">
          <label :for="`${id}-expires`">Expira em</label>
          <input :id="`${id}-expires`" v-model="form.expires" class="ui-input mono" type="datetime-local" :aria-invalid="Boolean(errors.expires_at_unix_seconds)" :aria-describedby="`${id}-expires-hint`">
          <p :id="`${id}-expires-hint`" class="field-hint">Horário do seu navegador. Vazio = nunca expira. Depois de expirado o SERVER não usa o perfil.</p>
          <FieldError :id="`${id}-expires-error`" :message="errors.expires_at_unix_seconds" />
        </div>
        <template v-if="!editing">
          <SecretFields :type="form.type" :values="secretValues" :errors="errors" />
          <FieldError :id="`${id}-secret-error`" class="wide" :message="errors.secret" />
        </template>
        <p v-if="errors.credential" class="notice wide" data-tone="err" role="alert">{{ errors.credential }}</p>
        <p v-if="errors.revision" class="notice wide" data-tone="err" role="alert">{{ errors.revision }}</p>
        <p v-if="!editing && Object.keys(errors).length" class="field-hint wide">Por segurança o segredo foi limpo do formulário: digite-o de novo antes de enviar.</p>
      </div>
      <div class="dlg-foot">
        <span></span>
        <div class="dlg-actions">
          <button class="ui-btn ui-btn-outline ui-btn-lg" type="button" @click="emit('close')">Cancelar</button>
          <button class="ui-btn ui-btn-primary ui-btn-lg" type="submit" :disabled="form.processing || !dirty">{{ form.processing ? 'Salvando…' : editing ? 'Salvar alterações' : 'Criar credencial' }}</button>
        </div>
      </div>
    </form>
  </ModalDialog>
</template>
