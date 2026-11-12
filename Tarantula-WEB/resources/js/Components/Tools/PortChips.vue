<script setup lang="ts">
import { ref } from 'vue';
import { parsePorts } from '../../lib/tools/runs';

// Portas do verificador como chips (padrão 22, 23, 443; 80, 830 e 8443 disponíveis; livre até 16). A 161 continua oferecida, com a nota fixa: SNMP usa UDP e este teste é TCP.
const model = defineModel<number[]>({ required: true });
const PRESETS = [22, 23, 80, 161, 443, 830, 8443];
const extra = ref('');
const error = ref<string | null>(null);
const toggle = (port: number) => { model.value = model.value.includes(port) ? model.value.filter((p) => p !== port) : [...model.value, port].slice(0, 16); };
function addCustom() {
  const parsed = parsePorts(extra.value);
  if ('error' in parsed) { error.value = parsed.error; return; }
  const merged = [...new Set([...model.value, ...parsed.ports])];
  if (merged.length > 16) { error.value = 'No máximo 16 portas por verificação.'; return; }
  model.value = merged; extra.value = ''; error.value = null;
}
</script>

<template>
  <div class="tool-ports">
    <div class="chips" role="group" aria-label="Portas TCP">
      <button v-for="p in [...new Set([...PRESETS, ...model])].sort((a, b) => a - b)" :key="p" type="button" class="tool-chip mono" :aria-pressed="model.includes(p)" @click="toggle(p)">{{ p }}</button>
    </div>
    <form class="tool-port-add" @submit.prevent="addCustom">
      <label class="sr-only" for="tool-port-extra">Outra porta (1 a 65535)</label>
      <input id="tool-port-extra" v-model="extra" class="ui-input mono" inputmode="numeric" placeholder="+ porta" maxlength="40" :aria-invalid="error !== null">
      <button class="ui-btn ui-btn-outline tool-sm" type="submit">Adicionar</button>
    </form>
    <p v-if="error" class="field-error" role="alert">{{ error }}</p>
    <p v-if="model.includes(161)" class="field-hint">SNMP usa UDP; este teste é TCP. A porta 161 só responde "aberta" se o equipamento também escutar em TCP.</p>
    <p class="field-hint">{{ model.length }} de 16 portas selecionadas.</p>
  </div>
</template>
