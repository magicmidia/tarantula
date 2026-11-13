<script setup lang="ts">
import { ref } from 'vue';
import ModalDialog from '../../Components/ModalDialog.vue';

// Exibição única do token de serviço. O valor vem do flash desta visita (nunca de prop, URL ou storage), vive só neste componente
// enquanto o diálogo está aberto e é descartado pelo pai ao fechar. O SERVER guarda apenas o hash: não há como mostrá-lo de novo.
defineProps<{ token: string }>();
const emit = defineEmits<{ close: [] }>();
const copied = ref(false);

async function copy(value: string) {
  try {
    await navigator.clipboard.writeText(value);
    copied.value = true;
  } catch {
    copied.value = false;
  }
}

// Fechar por Esc ou clique no fundo perderia o único exemplar: pede confirmação enquanto ele não foi copiado.
function close() {
  if (!copied.value && !window.confirm('O token ainda não foi copiado e não poderá ser exibido de novo. Fechar mesmo assim?')) return;
  emit('close');
}
</script>

<template>
  <ModalDialog title="Copie o token agora" subtitle="Este valor não será exibido de novo." @close="close">
    <div class="dlg-body">
      <div class="field wide">
        <label for="issued-service-token">Token de serviço</label>
        <div class="grant-token-row">
          <textarea id="issued-service-token" class="enrollment-secret" rows="3" readonly spellcheck="false" autocomplete="off" aria-describedby="issued-service-token-hint" :value="token"></textarea>
          <button class="ui-btn ui-btn-outline ui-btn-lg" type="button" @click="copy(token)">{{ copied ? 'Copiado' : 'Copiar' }}</button>
        </div>
        <p id="issued-service-token-hint" class="field-hint">O SERVER guarda só o hash. Se perder o valor, revogue o token e emita outro. Não o cole em argumentos de linha de comando, tíquetes nem mensagens.</p>
      </div>
      <div class="field wide">
        <p class="field-hint">Uso com a CLI: <span class="mono">tarantula token store</span> ou <span class="mono">--token-file</span>, a partir de um arquivo ou da entrada padrão; nunca como argumento.</p>
      </div>
      <span v-if="copied" class="sr-only" role="status">Token copiado para a área de transferência.</span>
    </div>
    <div class="dlg-foot">
      <span class="field-hint">Ao fechar, o valor some desta página.</span>
      <div class="dlg-actions"><button class="ui-btn ui-btn-primary" type="button" @click="close">Fechar</button></div>
    </div>
  </ModalDialog>
</template>
