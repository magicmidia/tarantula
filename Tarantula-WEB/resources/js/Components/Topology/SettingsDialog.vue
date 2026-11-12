<script setup lang="ts">
import { onMounted, ref } from 'vue';
import ModalDialog from '../ModalDialog.vue';
import { problemText, type Failure } from '../../lib/compliance';
import { callJson, mutate } from '../../lib/json';
import { topologyBase } from '../../lib/topology/api';

// Obsolescência (administrador): depois de quanto tempo um enlace OBSERVADO sem nova observação passa a "obsoleto". Entre 1 hora e 30 dias (o SERVER confere e recusa o resto);
// a tela mostra em horas. Enlace manual nunca fica obsoleto. Quem decide que um enlace está obsoleto é o SERVER (campo `stale`).
const props = defineProps<{ organizationId: string }>();
const emit = defineEmits<{ close: []; saved: [] }>();
const url = `${topologyBase(props.organizationId)}/settings`;
const revision = ref(0);
const hours = ref('');
const loading = ref(true);
const problem = ref<string | null>(null);
const busy = ref(false);
const saved = ref(false);

onMounted(async () => {
  const reply = await callJson<{ stale_after_seconds: number; revision: number }>('GET', url);
  loading.value = false;
  if (reply.ok) { revision.value = reply.data.revision; hours.value = String(reply.data.stale_after_seconds / 3600); } else problem.value = problemText(reply as Failure);
});
async function submit() {
  const value = Number(hours.value);
  if (!Number.isFinite(value) || value < 1 || value > 720) { problem.value = 'Informe de 1 a 720 horas (1 hora a 30 dias).'; return; }
  busy.value = true; problem.value = null; saved.value = false;
  const reply = await mutate<{ stale_after_seconds: number; revision: number }>('topo-settings', 'PUT', url, { stale_after_seconds: Math.round(value * 3600), revision: revision.value });
  busy.value = false;
  if (reply.ok) { revision.value = reply.data.revision; saved.value = true; emit('saved'); } else problem.value = problemText(reply);
}
</script>

<template>
  <ModalDialog title="Obsolescência dos enlaces" subtitle="Depois deste tempo sem nova observação, um enlace observado aparece como obsoleto." @close="emit('close')">
    <form @submit.prevent="submit">
      <div class="dlg-body">
        <p v-if="loading" class="wide" role="status">Carregando…</p>
        <div v-else class="field wide"><label for="topo-stale-hours">Horas até ficar obsoleto</label>
          <input id="topo-stale-hours" v-model="hours" class="ui-input mono" type="number" min="1" max="720" step="1" inputmode="numeric" required>
          <p class="field-hint">De 1 hora a 30 dias (720 horas). Vale para toda a organização; um enlace manual nunca fica obsoleto.</p></div>
        <p v-if="problem" class="notice wide" data-tone="err" role="alert">{{ problem }}</p>
        <p v-if="saved" class="notice wide" data-tone="ok" role="status">Salvo. O grafo será recarregado.</p>
      </div>
      <div class="dlg-foot">
        <span></span>
        <div class="dlg-actions">
          <button class="ui-btn ui-btn-outline ui-btn-lg" type="button" @click="emit('close')">Fechar</button>
          <button class="ui-btn ui-btn-primary ui-btn-lg" type="submit" :disabled="busy || loading">{{ busy ? 'Salvando…' : 'Salvar' }}</button>
        </div>
      </div>
    </form>
  </ModalDialog>
</template>
