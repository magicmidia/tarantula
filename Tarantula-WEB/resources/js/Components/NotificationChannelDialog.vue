<script setup lang="ts">
import { Link, useForm } from '@inertiajs/vue3';
import { computed, useId } from 'vue';
import FieldError from './FieldError.vue';
import ModalDialog from './ModalDialog.vue';
import { forgetIdempotencyKey, idempotencyKey } from '../lib/idempotency';
import { channelDraft, FORMATS, type Channel } from '../lib/notifications';

// Criar ou editar um canal. O segredo do webhook NUNCA é digitado aqui: é um perfil de credencial de finalidade `notification` (criado em
// Credenciais) que o canal só referencia. Na edição a tela só conhece o host; deixe o endereço em branco para manter o atual. O tipo não muda depois de criado.
const props = defineProps<{ organizationId: string; channel: Channel | null; profiles: { id: string; name: string; state: string }[]; profilesState: string; notice?: string }>();
const emit = defineEmits<{ close: []; stale: [message: string] }>();

const id = useId();
const base = computed(() => `/organizations/${encodeURIComponent(props.organizationId)}/notification-channels`);
const editing = computed(() => props.channel !== null);
const form = useForm({ ...channelDraft(props.channel), channel: '' });
const errors = computed(() => form.errors as Record<string, string>);
const slack = computed(() => form.format === 'slack_text');

async function submit() {
  form.clearErrors();
  const content = {
    name: form.name.trim(), enabled: form.enabled, kind: form.kind, revision: form.revision,
    ...(form.kind === 'webhook' ? { url: form.url.trim(), format: form.format, credential_profile_id: form.credential_profile_id } : { to: form.to, subject_prefix: form.subject_prefix }),
  };
  const scope = editing.value ? `notification-channel:${props.channel!.id}` : 'notification-channel:new';
  const key = await idempotencyKey(scope, content);
  const request = {
    preserveScroll: true,
    onSuccess: () => { forgetIdempotencyKey(scope); emit('close'); },
    onError: (problems: Record<string, string>) => { if (problems.revision) emit('stale', problems.revision); },
  };
  const send = form.transform(() => ({ ...content, idempotency_key: key }));
  if (editing.value) send.put(`${base.value}/${encodeURIComponent(props.channel!.id)}`, request); else send.post(base.value, request);
}
</script>

<template>
  <ModalDialog :title="editing ? 'Editar canal' : 'Novo canal de notificação'" :subtitle="editing ? channel?.name : 'E-mail ou webhook. O canal nunca guarda segredo.'" @close="emit('close')">
    <form autocomplete="off" @submit.prevent="submit">
      <div class="dlg-body">
        <p v-if="notice" class="notice wide" data-tone="warn" role="alert">{{ notice }}</p>
        <div class="field wide">
          <label :for="`${id}-name`">Nome <span class="req" aria-hidden="true">*</span></label>
          <input :id="`${id}-name`" v-model="form.name" class="ui-input" required maxlength="80" autofocus :aria-invalid="Boolean(errors.name)" :aria-describedby="errors.name ? `${id}-name-error` : undefined">
          <FieldError :id="`${id}-name-error`" :message="errors.name" />
        </div>
        <div class="field">
          <label :for="`${id}-kind`">Tipo</label>
          <span class="ui-select"><select :id="`${id}-kind`" v-model="form.kind" class="ui-input" :disabled="editing"><option value="email">E-mail</option><option value="webhook">Webhook</option></select></span>
        </div>
        <div class="field">
          <label class="switch-row"><span><span class="switch-name">Ligado</span><span class="switch-hint">Desligado, nada sai por este canal.</span></span><input v-model="form.enabled" type="checkbox" role="switch" class="switch-input"><span class="switch-track" aria-hidden="true"></span></label>
        </div>

        <template v-if="form.kind === 'email'">
          <div class="field wide">
            <label :for="`${id}-to`">Destinatários <span class="req" aria-hidden="true">*</span></label>
            <textarea :id="`${id}-to`" v-model="form.to" class="ui-input mono" rows="3" maxlength="2500" spellcheck="false" placeholder="uma-pessoa@exemplo.net" :aria-invalid="Boolean(errors.to)" :aria-describedby="errors.to ? `${id}-to-error` : `${id}-to-hint`"></textarea>
            <p :id="`${id}-to-hint`" class="field-hint">De 1 a 20 endereços, separados por linha ou vírgula. Texto simples; o SERVER recusa caracteres de controle.</p>
            <FieldError :id="`${id}-to-error`" :message="errors.to" />
          </div>
          <div class="field wide">
            <label :for="`${id}-prefix`">Prefixo do assunto</label>
            <input :id="`${id}-prefix`" v-model="form.subject_prefix" class="ui-input" maxlength="40" :aria-invalid="Boolean(errors.subject_prefix)" placeholder="[Tarantula]">
            <FieldError :id="`${id}-prefix-error`" :message="errors.subject_prefix" />
          </div>
        </template>
        <template v-else>
          <div class="field wide">
            <label :for="`${id}-format`">Formato</label>
            <span class="ui-select"><select :id="`${id}-format`" v-model="form.format" class="ui-input"><option v-for="(label, key) in FORMATS" :key="key" :value="key">{{ label }}</option></select></span>
            <FieldError :id="`${id}-format-error`" :message="errors.format" />
          </div>
          <div class="field wide">
            <label :for="`${id}-url`">Endereço (https) <span v-if="!editing" class="req" aria-hidden="true">*</span></label>
            <input :id="`${id}-url`" v-model="form.url" class="ui-input mono" :required="!editing" maxlength="300" spellcheck="false" :placeholder="editing ? `Em branco mantém o atual (${channel?.webhook?.host ?? 'host'})` : 'https://hooks.exemplo.net'" :aria-invalid="Boolean(errors.url)" :aria-describedby="errors.url ? `${id}-url-error` : `${id}-url-hint`">
            <p :id="`${id}-url-hint`" class="field-hint">
              Só https, sem usuário, query ou fragmento. O host precisa estar na lista de destinos da instalação (administrador global); o SERVER confere a cada envio.
              <template v-if="slack"> No formato Slack informe apenas <span class="mono">https://host</span>: o caminho do webhook é o segredo e fica no perfil de credencial.</template>
              <template v-if="editing"> Por segurança a tela só conhece o host do canal ({{ channel?.webhook?.host ?? '—' }}). Em branco, o endereço atual é mantido; para trocar, informe o endereço completo.</template>
            </p>
            <FieldError :id="`${id}-url-error`" :message="errors.url" />
          </div>
          <div class="field wide">
            <label :for="`${id}-profile`">Perfil de credencial <span class="req" aria-hidden="true">*</span></label>
            <span class="ui-select"><select :id="`${id}-profile`" v-model="form.credential_profile_id" class="ui-input" :disabled="profilesState !== 'ready'" :aria-invalid="Boolean(errors.credential_profile_id)" :aria-describedby="`${id}-profile-hint`">
              <option value="" disabled>{{ profiles.length === 0 ? 'Nenhum perfil de notificação' : 'Escolha o perfil' }}</option>
              <option v-for="profile in profiles" :key="profile.id" :value="profile.id">{{ profile.name }}{{ profile.state === 'expired' ? ' (vencido)' : '' }}</option>
            </select></span>
            <p :id="`${id}-profile-hint`" class="field-hint">
              <template v-if="profilesState !== 'ready'">Não foi possível carregar os perfis de credencial agora.</template>
              <template v-else-if="profiles.length === 0">Falta um perfil com a finalidade “Notificação” (token HTTPS de pelo menos 32 bytes). Crie-o em <Link :href="`/organizations/${encodeURIComponent(organizationId)}/credentials`">Credenciais</Link>.</template>
              <template v-else>{{ slack ? 'O token do perfil é o caminho do webhook do Slack.' : 'O token do perfil é a chave HMAC que assina cada envio.' }} O segredo nunca é exibido.</template>
            </p>
            <FieldError :id="`${id}-profile-error`" :message="errors.credential_profile_id" />
          </div>
        </template>
        <p v-if="errors.channel" class="notice wide" data-tone="err" role="alert">{{ errors.channel }}</p>
        <p v-if="errors.revision" class="notice wide" data-tone="err" role="alert">{{ errors.revision }}</p>
      </div>
      <div class="dlg-foot">
        <span></span>
        <div class="dlg-actions">
          <button class="ui-btn ui-btn-outline ui-btn-lg" type="button" @click="emit('close')">Cancelar</button>
          <button class="ui-btn ui-btn-primary ui-btn-lg" type="submit" :disabled="form.processing">{{ form.processing ? 'Salvando…' : editing ? 'Salvar alterações' : 'Criar canal' }}</button>
        </div>
      </div>
    </form>
  </ModalDialog>
</template>
