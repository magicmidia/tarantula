<script setup lang="ts">
import { computed, useId } from 'vue';
import FieldError from '../../Components/FieldError.vue';
import { CREDENTIAL_TYPES, type CredentialType } from '../../lib/credentials';

// Campos de segredo (SOMENTE-ESCRITA) do tipo escolhido: nunca recebem valor do SERVER, não completam sozinhos, não são
// lembrados pelo navegador e o pai os esvazia depois de cada envio. O SERVER valida o formato de cada membro.
const props = defineProps<{ type: CredentialType; values: Record<string, string>; errors: Record<string, string>; rotating?: boolean }>();
const id = useId();
const fields = computed(() => CREDENTIAL_TYPES[props.type].secret);
</script>

<template>
  <div v-for="field in fields" :key="field.key" class="field wide">
    <label :for="`${id}-${field.key}`">{{ field.label }} <span v-if="field.required" class="req" aria-hidden="true">*</span></label>
    <textarea v-if="field.multiline" :id="`${id}-${field.key}`" v-model="values[field.key]" class="ui-input mono v4-secret-area" rows="4" spellcheck="false" autocomplete="off" autocapitalize="off"
      data-1p-ignore data-lpignore="true" :required="field.required" :aria-invalid="Boolean(errors[`secret_${field.key}`])"
      :aria-describedby="`${id}-${field.key}-hint${errors[`secret_${field.key}`] ? ` ${id}-${field.key}-error` : ''}`"></textarea>
    <input v-else :id="`${id}-${field.key}`" v-model="values[field.key]" class="ui-input" type="password" spellcheck="false" autocomplete="new-password" autocapitalize="off"
      data-1p-ignore data-lpignore="true" :required="field.required" :aria-invalid="Boolean(errors[`secret_${field.key}`])"
      :aria-describedby="`${id}-${field.key}-hint${errors[`secret_${field.key}`] ? ` ${id}-${field.key}-error` : ''}`">
    <p :id="`${id}-${field.key}-hint`" class="field-hint">{{ (rotating ? field.rotateHint : undefined) ?? field.hint ?? 'Somente-escrita: depois de salvo, o valor não pode mais ser lido.' }}</p>
    <FieldError :id="`${id}-${field.key}-error`" :message="errors[`secret_${field.key}`]" />
  </div>
</template>
