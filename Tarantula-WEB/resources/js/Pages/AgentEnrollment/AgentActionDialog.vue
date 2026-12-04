<script setup lang="ts">
import { useForm } from '@inertiajs/vue3';
import { computed, useId } from 'vue';
import FieldError from '../../Components/FieldError.vue';
import ModalDialog from '../../Components/ModalDialog.vue';
import ReauthInput from '../../Components/ReauthInput.vue';
import { forgetIdempotencyKey, idempotencyKey } from '../../lib/idempotency';
import { reauthBody, reauthIssue, reauthLabel, reauthValid, useFactorOn } from '../../lib/reauth';

// As três ações sobre um AGENT da organização. Quem pode, a revisão, o estado e a prova são decididos pelo SERVER; a tela só repassa e mostra a
// resposta dele. A prova (código ou senha) vai ao SERVER uma vez e é esvaziada ao fim de cada envio (nunca entra na chave de idempotência).
type Kind = 'label' | 'revoke' | 'reconfirm' | 'reenroll';
type Agent = { id: string; label: string | null; revision: number };
const props = defineProps<{ kind: Kind; organizationId: string; agent: Agent }>();
const emit = defineEmits<{ close: [] }>();

const id = useId();
const factorOn = useFactorOn();
const form = useForm({ label: props.agent.label ?? '', expires_in_seconds: 1800, proof: '', idempotency_key: '' });
const errors = computed(() => form.errors as Record<string, string | undefined>);
const needsProof = computed(() => props.kind !== 'label');
const name = computed(() => props.agent.label ?? `AGENT ${props.agent.id.slice(0, 8)}`);
const COPY: Record<Kind, { title: string; button: string }> = {
  label: { title: 'Rótulo do AGENT', button: 'Salvar rótulo' },
  revoke: { title: 'Revogar vínculo', button: 'Revogar vínculo' },
  reconfirm: { title: 'Reconfirmar vínculo', button: 'Reconfirmar vínculo' },
  reenroll: { title: 'Reinscrever AGENT', button: 'Emitir grant de reinscrição' },
};

async function submit() {
  form.clearErrors();
  if (needsProof.value && !reauthValid(factorOn.value, form.proof)) { form.setError('proof', reauthIssue(factorOn.value)); return; }
  const base = `/organizations/${encodeURIComponent(props.organizationId)}/agents/${encodeURIComponent(props.agent.id)}`;
  const scope = `agent:${props.kind}:${props.agent.id}`;
  const content = props.kind === 'label' ? { label: form.label.trim(), revision: props.agent.revision }
    : props.kind === 'revoke' || props.kind === 'reconfirm' ? { revision: props.agent.revision } : { expires_in_seconds: form.expires_in_seconds };
  const key = await idempotencyKey(scope, content);
  const body = { ...content, ...(needsProof.value ? reauthBody(factorOn.value, form.proof) : {}), idempotency_key: key };
  const options = { preserveScroll: true, onSuccess: () => { forgetIdempotencyKey(scope); emit('close'); }, onFinish: () => form.reset('proof') };
  const send = form.transform(() => body);
  if (props.kind === 'label') send.patch(base, options);
  else send.post(props.kind === 'revoke' ? `${base}/revoke-binding` : props.kind === 'reconfirm' ? `${base}/reconfirm-binding` : `${base}/reenrollment-grants`, options);
}
</script>

<template>
  <ModalDialog :title="COPY[kind].title" :subtitle="name" @close="emit('close')">
    <form autocomplete="off" @submit.prevent="submit">
      <div class="dlg-body">
        <div v-if="kind === 'label'" class="field wide">
          <label :for="`${id}-label`">Rótulo</label>
          <input :id="`${id}-label`" v-model="form.label" class="ui-input" maxlength="80" autofocus :aria-invalid="Boolean(errors.label)" :aria-describedby="`${id}-label-hint${errors.label ? ` ${id}-label-error` : ''}`">
          <p :id="`${id}-label-hint`" class="field-hint">É o nome que ESTA organização dá ao AGENT. Em branco, remove o rótulo.</p>
          <FieldError :id="`${id}-label-error`" :message="errors.label" />
        </div>
        <p v-else-if="kind === 'revoke'" class="notice wide" data-tone="err">Revogar o vínculo encerra a relação deste AGENT com a organização: as sessões dele aqui caem no próximo quadro e o que ele ainda guarda para esta organização não é mais aceito. A identidade e os vínculos com outras organizações não mudam. Para ligar o AGENT de novo, reinscreva-o.</p>
        <p v-else-if="kind === 'reconfirm'" class="notice wide" data-tone="warn">O vínculo foi suspenso porque outra organização reinscreveu este AGENT (novo par de chaves). Reconfirme só se você reconhece essa reinscrição: o AGENT volta a ser aceito por esta organização.</p>
        <template v-else>
          <div class="field wide">
            <label :for="`${id}-ttl`">Validade do grant (segundos)</label>
            <input :id="`${id}-ttl`" v-model.number="form.expires_in_seconds" class="ui-input mono" type="number" step="1" required :aria-invalid="Boolean(errors.expires_in_seconds)" :aria-describedby="`${id}-ttl-hint${errors.expires_in_seconds ? ` ${id}-ttl-error` : ''}`">
            <p :id="`${id}-ttl-hint`" class="field-hint">Padrão de 30 minutos; o SERVER define o mínimo e o máximo aceitos.</p>
            <FieldError :id="`${id}-ttl-error`" :message="errors.expires_in_seconds" />
          </div>
          <p class="field-hint wide">O token aparece uma única vez, logo depois de confirmar. O AGENT mantém o mesmo ID e a mesma fila local, com um par de chaves novo; os certificados anteriores deixam de valer. Um AGENT ligado a mais de uma organização só o administrador global reinscreve.</p>
        </template>

        <div v-if="needsProof" class="field wide">
          <label :for="`${id}-proof`">{{ reauthLabel(factorOn, 'Código atual do autenticador') }} <span class="req" aria-hidden="true">*</span></label>
          <ReauthInput :id="`${id}-proof`" v-model="form.proof" :factor-on="factorOn" required :aria-invalid="Boolean(errors.proof)" :aria-describedby="errors.proof ? `${id}-proof-error` : undefined" />
          <FieldError :id="`${id}-proof-error`" :message="errors.proof" />
        </div>
        <p v-if="errors.agent" class="notice wide" data-tone="err" role="alert">{{ errors.agent }}</p>
      </div>
      <div class="dlg-foot">
        <span class="field-hint">{{ needsProof ? 'A confirmação vai só ao SERVER, uma vez.' : 'O SERVER confirma antes de a tela dar a ação por feita.' }}</span>
        <div class="dlg-actions">
          <button class="ui-btn ui-btn-outline" type="button" @click="emit('close')">Cancelar</button>
          <button class="ui-btn" :class="kind === 'revoke' ? 'ui-btn-outline ui-btn-danger' : 'ui-btn-primary'" type="submit" :disabled="form.processing">{{ form.processing ? 'Aguardando o SERVER…' : COPY[kind].button }}</button>
        </div>
      </div>
    </form>
  </ModalDialog>
</template>
