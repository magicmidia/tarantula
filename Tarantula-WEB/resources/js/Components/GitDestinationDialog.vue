<script setup lang="ts">
import { computed, useId } from 'vue';
import { Link, useForm } from '@inertiajs/vue3';
import FieldError from './FieldError.vue';
import ModalDialog from './ModalDialog.vue';
import { gitProfilesFor, typeLabel } from '../lib/credentials';
import { changedFields, createBody, draftOf, urlScheme, type GitDestination, type GitProfile } from '../lib/gitExport';
import { forgetIdempotencyKey, idempotencyKey } from '../lib/idempotency';

// Criar (nasce desligado) ou editar um destino de exportação Git. A credencial é um PERFIL de finalidade `git_export` (somente-escrita,
// criado em Credenciais): esta tela só escolhe qual, nunca vê o segredo. Editar envia só o que mudou; o SERVER valida o resultado inteiro.
const props = defineProps<{
  organizationId: string; destination: GitDestination | null; profiles: GitProfile[]; profilesState: 'ready' | 'unavailable'; truncated: boolean;
  hostAllowlistConfigured: boolean; notice?: string;
}>();
const emit = defineEmits<{ close: []; stale: [message: string] }>();

const id = useId();
const base = computed(() => `/organizations/${encodeURIComponent(props.organizationId)}/git-export/destinations`);
const editing = computed(() => props.destination !== null);
const initial = draftOf(props.destination);
const form = useForm({
  name: initial.name, url: initial.url, branch: initial.branch, base_dir: initial.base_dir, author_name: initial.author_name, author_email: initial.author_email,
  credential_id: initial.credential_id, ssh_host_key: initial.ssh_host_key, revision: props.destination?.revision ?? 1,
  git: '', // só ancora a mensagem geral de erro (setError); o corpo enviado é montado em transform()
});
const errors = computed(() => form.errors as Record<string, string>);
const draft = computed(() => ({
  name: form.name, url: form.url, branch: form.branch, base_dir: form.base_dir, author_name: form.author_name, author_email: form.author_email,
  credential_id: form.credential_id, ssh_host_key: form.ssh_host_key,
}));
const scheme = computed(() => urlScheme(form.url));
const options = computed(() => gitProfilesFor(props.profiles, scheme.value) as GitProfile[]);
const dirty = computed(() => !editing.value || Object.keys(changedFields(props.destination!, draft.value)).length > 0);
// A credencial atual pode não servir mais ao endereço (trocou de ssh para https): o SERVER recusa, a tela avisa antes.
const currentMismatch = computed(() => form.credential_id !== '' && !options.value.some((profile) => profile.id === form.credential_id));

async function submit() {
  form.clearErrors();
  const scope = editing.value ? `git-destination:${props.destination!.id}` : 'git-destination:new';
  let content: Record<string, unknown>;
  if (editing.value) {
    content = { ...changedFields(props.destination!, draft.value), revision: form.revision };
  } else {
    if (form.credential_id === '') { form.setError('credential_id', 'Escolha o perfil de credencial do destino.'); return; }
    content = createBody(draft.value);
  }
  const key = await idempotencyKey(scope, content);
  const request = {
    preserveScroll: true,
    onSuccess: () => { forgetIdempotencyKey(scope); emit('close'); },
    onError: (problems: Record<string, string>) => { if (problems.revision) emit('stale', problems.revision); },
  };
  const send = form.transform(() => ({ ...content, idempotency_key: key }));
  if (editing.value) send.patch(`${base.value}/${encodeURIComponent(props.destination!.id)}`, request);
  else send.post(base.value, request);
}
</script>

<template>
  <ModalDialog :title="editing ? 'Editar destino' : 'Novo destino Git'" :subtitle="editing ? destination?.name : 'O destino nasce desligado: nada é exportado até alguém ligá-lo.'" @close="emit('close')">
    <form autocomplete="off" @submit.prevent="submit">
      <div class="dlg-body">
        <p v-if="notice" class="notice wide" data-tone="warn" role="alert">{{ notice }}</p>
        <p v-if="!hostAllowlistConfigured" class="notice wide" data-tone="warn" role="status">A instalação não definiu a lista de hosts permitidos: o SERVER recusa o endereço de qualquer destino até que quem opera o SERVER a defina.</p>
        <div class="field wide">
          <label :for="`${id}-name`">Nome <span class="req" aria-hidden="true">*</span></label>
          <input :id="`${id}-name`" v-model="form.name" class="ui-input" required maxlength="120" autofocus autocomplete="off" :aria-invalid="Boolean(errors.name)" :aria-describedby="errors.name ? `${id}-name-error` : undefined">
          <FieldError :id="`${id}-name-error`" :message="errors.name" />
        </div>
        <div class="field wide">
          <label :for="`${id}-url`">Endereço do repositório <span class="req" aria-hidden="true">*</span></label>
          <input :id="`${id}-url`" v-model="form.url" class="ui-input mono" required maxlength="300" autocomplete="off" spellcheck="false" placeholder="ssh://git@host/grupo/repo.git" :aria-invalid="Boolean(errors.url)" :aria-describedby="errors.url ? `${id}-url-error` : `${id}-url-hint`">
          <p :id="`${id}-url-hint`" class="field-hint">https://host/caminho ou ssh://usuario@host/caminho. Sem senha no endereço; o host precisa estar na lista da instalação. Mudar o endereço faz o SERVER esquecer o remoto anterior e não reenvia o histórico já exportado.</p>
          <FieldError :id="`${id}-url-error`" :message="errors.url" />
        </div>
        <div class="field">
          <label :for="`${id}-branch`">Ramo <span class="req" aria-hidden="true">*</span></label>
          <input :id="`${id}-branch`" v-model="form.branch" class="ui-input mono" required maxlength="100" autocomplete="off" spellcheck="false" :aria-invalid="Boolean(errors.branch)" :aria-describedby="errors.branch ? `${id}-branch-error` : undefined">
          <FieldError :id="`${id}-branch-error`" :message="errors.branch" />
        </div>
        <div class="field">
          <label :for="`${id}-dir`">Diretório-base</label>
          <input :id="`${id}-dir`" v-model="form.base_dir" class="ui-input mono" maxlength="260" autocomplete="off" spellcheck="false" placeholder="raiz do repositório" :aria-invalid="Boolean(errors.base_dir)" :aria-describedby="errors.base_dir ? `${id}-dir-error` : `${id}-dir-hint`">
          <p :id="`${id}-dir-hint`" class="field-hint">Até quatro segmentos seguros. Mudar não move o que já foi exportado.</p>
          <FieldError :id="`${id}-dir-error`" :message="errors.base_dir" />
        </div>
        <div class="field">
          <label :for="`${id}-author`">Autor dos commits <span class="req" aria-hidden="true">*</span></label>
          <input :id="`${id}-author`" v-model="form.author_name" class="ui-input" required maxlength="100" autocomplete="off" :aria-invalid="Boolean(errors.author_name)" :aria-describedby="errors.author_name ? `${id}-author-error` : undefined">
          <FieldError :id="`${id}-author-error`" :message="errors.author_name" />
        </div>
        <div class="field">
          <label :for="`${id}-email`">E-mail do autor <span class="req" aria-hidden="true">*</span></label>
          <input :id="`${id}-email`" v-model="form.author_email" class="ui-input mono" type="email" required maxlength="120" autocomplete="off" spellcheck="false" :aria-invalid="Boolean(errors.author_email)" :aria-describedby="errors.author_email ? `${id}-email-error` : undefined">
          <FieldError :id="`${id}-email-error`" :message="errors.author_email" />
        </div>
        <div class="field wide">
          <label :for="`${id}-credential`">Credencial <span class="req" aria-hidden="true">*</span></label>
          <span class="ui-select"><select :id="`${id}-credential`" v-model="form.credential_id" class="ui-input" :disabled="profilesState !== 'ready'" :aria-invalid="Boolean(errors.credential_id) || currentMismatch" :aria-describedby="`${id}-credential-hint`">
            <option value="" disabled>{{ options.length === 0 ? 'Nenhum perfil serve ao endereço' : 'Escolha o perfil' }}</option>
            <option v-for="profile in options" :key="profile.id" :value="profile.id">{{ profile.name }} · {{ typeLabel(profile.type) }}</option>
          </select></span>
          <p :id="`${id}-credential-hint`" class="field-hint">
            <template v-if="profilesState !== 'ready'">Não foi possível carregar os perfis de credencial agora.</template>
            <template v-else-if="options.length === 0">Falta um perfil com a finalidade “Exportação Git” compatível com o endereço (ssh:// usa chave SSH sem frase-senha; https:// usa token ou usuário e senha). Crie-o em <Link :href="`/organizations/${encodeURIComponent(organizationId)}/credentials`">Credenciais</Link>.</template>
            <template v-else>Só aparecem perfis de exportação Git ativos e compatíveis com o endereço. O segredo nunca é exibido.</template>
            <template v-if="truncated"> A lista está incompleta: há mais perfis do que a tela carrega.</template>
          </p>
          <p v-if="currentMismatch && editing" class="field-hint">A credencial atual não serve ao endereço informado: escolha outra antes de salvar.</p>
          <FieldError :id="`${id}-credential-error`" :message="errors.credential_id" />
        </div>
        <div v-if="scheme === 'ssh'" class="field wide">
          <label :for="`${id}-hostkey`">Chave pública do servidor SSH <span v-if="!editing || !destination?.ssh_host_key_fingerprint" class="req" aria-hidden="true">*</span></label>
          <textarea :id="`${id}-hostkey`" v-model="form.ssh_host_key" class="ui-input mono" rows="2" maxlength="1000" spellcheck="false" placeholder="ssh-ed25519 AAAA…" :aria-invalid="Boolean(errors.ssh_host_key)" :aria-describedby="errors.ssh_host_key ? `${id}-hostkey-error` : `${id}-hostkey-hint`"></textarea>
          <p :id="`${id}-hostkey-hint`" class="field-hint">
            Parte “tipo base64” de uma linha do known_hosts. O SERVER só conecta se o servidor apresentar exatamente esta chave (nada de “aceitar o primeiro”).
            <template v-if="editing && destination?.ssh_host_key_fingerprint"> Fixada hoje: <span class="mono">{{ destination.ssh_host_key_fingerprint }}</span>. Deixe em branco para manter.</template>
          </p>
          <FieldError :id="`${id}-hostkey-error`" :message="errors.ssh_host_key" />
        </div>
        <p v-if="errors.git" class="notice wide" data-tone="err" role="alert">{{ errors.git }}</p>
        <p v-if="errors.revision" class="notice wide" data-tone="err" role="alert">{{ errors.revision }}</p>
      </div>
      <div class="dlg-foot">
        <span></span>
        <div class="dlg-actions">
          <button class="ui-btn ui-btn-outline ui-btn-lg" type="button" @click="emit('close')">Cancelar</button>
          <button class="ui-btn ui-btn-primary ui-btn-lg" type="submit" :disabled="form.processing || !dirty">{{ form.processing ? 'Salvando…' : editing ? 'Salvar alterações' : 'Criar destino' }}</button>
        </div>
      </div>
    </form>
  </ModalDialog>
</template>
