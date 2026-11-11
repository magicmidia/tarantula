<script setup lang="ts">
import { useForm } from '@inertiajs/vue3';
import { computed, useId } from 'vue';
import FieldError from './FieldError.vue';
import ModalDialog from './ModalDialog.vue';
import { SEVERITIES, TYPES } from '../lib/alerts';
import { forgetIdempotencyKey, idempotencyKey } from '../lib/idempotency';
import { MODES, ruleDraft, type Channel, type Rule } from '../lib/notifications';

// Regra: quais alertas (tipos e severidade mínima) vão para quais canais (1 a 5), de imediato ou no resumo diário. Quem decide o envio é o SERVER.
const props = defineProps<{ organizationId: string; rule: Rule | null; channels: Channel[] }>();
const emit = defineEmits<{ close: []; stale: [message: string] }>();

const id = useId();
const base = computed(() => `/organizations/${encodeURIComponent(props.organizationId)}/notification-rules`);
const editing = computed(() => props.rule !== null);
const form = useForm({ ...ruleDraft(props.rule), rule: '' });
const errors = computed(() => form.errors as Record<string, string>);
const types = Object.keys(TYPES).sort((a, b) => TYPES[a].localeCompare(TYPES[b], 'pt-BR'));
const known = computed(() => new Set(props.channels.map((c) => c.id)));
const orphans = computed(() => form.channel_ids.filter((channel) => !known.value.has(channel)));

function toggle(list: string[], value: string, on: boolean) {
  const index = list.indexOf(value);
  if (on && index < 0) list.push(value); else if (!on && index >= 0) list.splice(index, 1);
}

async function submit() {
  form.clearErrors();
  const content = { name: form.name.trim(), enabled: form.enabled, channel_ids: form.channel_ids, all_types: form.all_types, alert_types: form.all_types ? [] : form.alert_types, min_severity: form.min_severity, mode: form.mode, revision: form.revision };
  const scope = editing.value ? `notification-rule:${props.rule!.id}` : 'notification-rule:new';
  const key = await idempotencyKey(scope, content);
  const request = {
    preserveScroll: true,
    onSuccess: () => { forgetIdempotencyKey(scope); emit('close'); },
    onError: (problems: Record<string, string>) => { if (problems.revision) emit('stale', problems.revision); },
  };
  const send = form.transform(() => ({ ...content, idempotency_key: key }));
  if (editing.value) send.put(`${base.value}/${encodeURIComponent(props.rule!.id)}`, request); else send.post(base.value, request);
}
</script>

<template>
  <ModalDialog :title="editing ? 'Editar regra' : 'Nova regra de notificação'" :subtitle="editing ? rule?.name : 'Escolhe quais alertas saem por quais canais.'" @close="emit('close')">
    <form autocomplete="off" @submit.prevent="submit">
      <div class="dlg-body">
        <div class="field wide">
          <label :for="`${id}-name`">Nome <span class="req" aria-hidden="true">*</span></label>
          <input :id="`${id}-name`" v-model="form.name" class="ui-input" required maxlength="80" autofocus :aria-invalid="Boolean(errors.name)" :aria-describedby="errors.name ? `${id}-name-error` : undefined">
          <FieldError :id="`${id}-name-error`" :message="errors.name" />
        </div>
        <fieldset class="field wide rule-fieldset" :aria-describedby="errors.channel_ids ? `${id}-channels-error` : undefined">
          <legend>Canais (1 a 5) <span class="req" aria-hidden="true">*</span></legend>
          <p v-if="channels.length === 0" class="field-hint">Crie um canal antes de criar uma regra.</p>
          <label v-for="channel in channels" :key="channel.id" class="rule-check"><input type="checkbox" :checked="form.channel_ids.includes(channel.id)" @change="toggle(form.channel_ids, channel.id, ($event.target as HTMLInputElement).checked)"> {{ channel.name }} <span class="v4-sub">{{ channel.kind === 'email' ? 'e-mail' : 'webhook' }}{{ channel.enabled ? '' : ' · desligado' }}</span></label>
          <p v-if="orphans.length" class="field-hint">Há {{ orphans.length }} canal(is) que a tela não conhece; desmarque os que sobrarem se o SERVER recusar.</p>
          <FieldError :id="`${id}-channels-error`" :message="errors.channel_ids" />
        </fieldset>
        <fieldset class="field wide rule-fieldset" :aria-describedby="errors.alert_types ? `${id}-types-error` : undefined">
          <legend>Tipos de alerta</legend>
          <label class="rule-check"><input v-model="form.all_types" type="checkbox"> Todos os tipos (inclusive os que forem criados depois)</label>
          <div v-if="!form.all_types" class="rule-types">
            <label v-for="code in types" :key="code" class="rule-check"><input type="checkbox" :checked="form.alert_types.includes(code)" @change="toggle(form.alert_types, code, ($event.target as HTMLInputElement).checked)"> {{ TYPES[code] }}</label>
          </div>
          <FieldError :id="`${id}-types-error`" :message="errors.alert_types" />
        </fieldset>
        <div class="field">
          <label :for="`${id}-sev`">Severidade mínima</label>
          <span class="ui-select"><select :id="`${id}-sev`" v-model="form.min_severity" class="ui-input"><option v-for="(info, key) in SEVERITIES" :key="key" :value="key">{{ key === 'low' ? 'Baixa (todas)' : key === 'medium' ? 'Média e acima' : 'Só críticas' }}</option></select></span>
          <FieldError :id="`${id}-sev-error`" :message="errors.min_severity" />
        </div>
        <div class="field">
          <label :for="`${id}-mode`">Quando enviar</label>
          <span class="ui-select"><select :id="`${id}-mode`" v-model="form.mode" class="ui-input"><option v-for="(label, key) in MODES" :key="key" :value="key">{{ label }}</option></select></span>
          <FieldError :id="`${id}-mode-error`" :message="errors.mode" />
        </div>
        <div class="field wide">
          <label class="switch-row"><span><span class="switch-name">Ligada</span><span class="switch-hint">Desligada, a regra não envia nada.</span></span><input v-model="form.enabled" type="checkbox" role="switch" class="switch-input"><span class="switch-track" aria-hidden="true"></span></label>
        </div>
        <p v-if="errors.rule" class="notice wide" data-tone="err" role="alert">{{ errors.rule }}</p>
        <p v-if="errors.revision" class="notice wide" data-tone="err" role="alert">{{ errors.revision }}</p>
      </div>
      <div class="dlg-foot">
        <span></span>
        <div class="dlg-actions">
          <button class="ui-btn ui-btn-outline ui-btn-lg" type="button" @click="emit('close')">Cancelar</button>
          <button class="ui-btn ui-btn-primary ui-btn-lg" type="submit" :disabled="form.processing">{{ form.processing ? 'Salvando…' : editing ? 'Salvar alterações' : 'Criar regra' }}</button>
        </div>
      </div>
    </form>
  </ModalDialog>
</template>
