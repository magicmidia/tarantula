<script setup lang="ts">
import { useForm } from '@inertiajs/vue3';
import { computed, useId } from 'vue';
import FieldError from './FieldError.vue';
import ModalDialog from './ModalDialog.vue';
import { forgetIdempotencyKey, idempotencyKey } from '../lib/idempotency';
import { SCOPES, windowDraft, type ChangeWindow } from '../lib/schedules';

// Janela de mudança: cron + duração em um fuso IANA, com escopo. Ela SÓ SINALIZA "mudança fora da janela"; não impede nenhuma mudança nem coleta.
// Cada edição grava uma revisão nova (o histórico fica).
const props = defineProps<{ organizationId: string; window: ChangeWindow | null; notice?: string }>();
const emit = defineEmits<{ close: []; stale: [message: string] }>();

const id = useId();
const base = computed(() => `/organizations/${encodeURIComponent(props.organizationId)}/change-windows`);
const editing = computed(() => props.window !== null);
const form = useForm({ ...windowDraft(props.window), window: '' });
const errors = computed(() => form.errors as Record<string, string>);

async function submit() {
  form.clearErrors();
  const content = { ...windowDraft(null), name: form.name.trim(), enabled: form.enabled, scope_kind: form.scope_kind, scope_values: form.scope_kind === 'all' ? '' : form.scope_values, cron: form.cron.trim(), time_zone: form.time_zone.trim(), duration_minutes: Number(form.duration_minutes), revision: form.revision };
  const scope = editing.value ? `change-window:${props.window!.id}` : 'change-window:new';
  const key = await idempotencyKey(scope, content);
  const request = {
    preserveScroll: true,
    onSuccess: () => { forgetIdempotencyKey(scope); emit('close'); },
    onError: (problems: Record<string, string>) => { if (problems.window && /mudou desde a leitura/.test(problems.window)) emit('stale', problems.window); },
  };
  const send = form.transform(() => ({ ...content, idempotency_key: key }));
  if (editing.value) send.put(`${base.value}/${encodeURIComponent(props.window!.id)}`, request); else send.post(base.value, request);
}
</script>

<template>
  <ModalDialog :title="editing ? 'Editar janela de mudança' : 'Nova janela de mudança'" :subtitle="editing ? window?.name : 'Só sinaliza mudanças fora do horário: não impede nada.'" @close="emit('close')">
    <form autocomplete="off" @submit.prevent="submit">
      <div class="dlg-body">
        <p v-if="notice" class="notice wide" data-tone="warn" role="alert">{{ notice }}</p>
        <div class="field wide">
          <label :for="`${id}-name`">Nome <span class="req" aria-hidden="true">*</span></label>
          <input :id="`${id}-name`" v-model="form.name" class="ui-input" required maxlength="120" autofocus :aria-invalid="Boolean(errors.name)">
          <FieldError :id="`${id}-name-error`" :message="errors.name" />
        </div>
        <div class="field"><label :for="`${id}-cron`">Início (cron) <span class="req" aria-hidden="true">*</span></label><input :id="`${id}-cron`" v-model="form.cron" class="ui-input mono" required minlength="9" maxlength="128" spellcheck="false" :aria-invalid="Boolean(errors.cron)"><FieldError :id="`${id}-cron-error`" :message="errors.cron" /></div>
        <div class="field"><label :for="`${id}-tz`">Fuso (IANA) <span class="req" aria-hidden="true">*</span></label><input :id="`${id}-tz`" v-model="form.time_zone" class="ui-input mono" required maxlength="64" spellcheck="false" :aria-invalid="Boolean(errors.time_zone)"><FieldError :id="`${id}-tz-error`" :message="errors.time_zone" /></div>
        <div class="field">
          <label :for="`${id}-dur`">Duração (minutos) <span class="req" aria-hidden="true">*</span></label>
          <input :id="`${id}-dur`" v-model="form.duration_minutes" class="ui-input mono" type="number" min="1" max="10080" required :aria-invalid="Boolean(errors.duration_minutes)">
          <p class="field-hint">De 1 minuto a 7 dias. Um instante está dentro quando algum início ≤ instante &lt; início + duração.</p>
          <FieldError :id="`${id}-dur-error`" :message="errors.duration_minutes" />
        </div>
        <div class="field">
          <label class="switch-row"><span><span class="switch-name">Ligada</span><span class="switch-hint">Desligada, não conta como janela.</span></span><input v-model="form.enabled" type="checkbox" role="switch" class="switch-input"><span class="switch-track" aria-hidden="true"></span></label>
        </div>
        <div class="field">
          <label :for="`${id}-scope`">Escopo</label>
          <span class="ui-select"><select :id="`${id}-scope`" v-model="form.scope_kind" class="ui-input"><option v-for="(label, key) in SCOPES" :key="key" :value="key">{{ label }}</option></select></span>
        </div>
        <div v-if="form.scope_kind !== 'all'" class="field wide">
          <label :for="`${id}-values`">Valores do escopo <span class="req" aria-hidden="true">*</span></label>
          <textarea :id="`${id}-values`" v-model="form.scope_values" class="ui-input mono" rows="3" spellcheck="false" :aria-invalid="Boolean(errors.scope)"></textarea>
          <p class="field-hint">{{ { tags_any: 'Etiquetas', sites: 'IDs de site', assets: 'IDs de dispositivo' }[form.scope_kind] }}, de 1 a 100, separados por linha ou vírgula.</p>
        </div>
        <FieldError :id="`${id}-scope-error`" :message="errors.scope" />
        <p v-if="errors.window" class="notice wide" data-tone="err" role="alert">{{ errors.window }}</p>
      </div>
      <div class="dlg-foot"><span></span><div class="dlg-actions">
        <button class="ui-btn ui-btn-outline ui-btn-lg" type="button" @click="emit('close')">Cancelar</button>
        <button class="ui-btn ui-btn-primary ui-btn-lg" type="submit" :disabled="form.processing">{{ form.processing ? 'Salvando…' : editing ? 'Salvar alterações' : 'Criar janela' }}</button>
      </div></div>
    </form>
  </ModalDialog>
</template>
